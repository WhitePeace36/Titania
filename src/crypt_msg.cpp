/*
 * crypt32 messages and objects: PKCS#7 messages (CryptMsg*), CryptQueryObject, Authenticode
 * (WinVerifyTrust), base64/hex strings (CryptBinaryToString, CryptStringToBinary), DPAPI.
 */
#include "crypt_int.h"
#include <algorithm>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/x509v3.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

using namespace cr;

namespace {
int asn1_len(const ASN1_STRING *a)
{
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    return (int)ASN1_STRING_get_length(a);
#else
    return ASN1_STRING_length(a);
#endif
}
typedef BLOB BLOB_;
typedef CERT_INFO CERT_INFO_;
typedef ALGID ALGID_;
struct GUID { DWORD a; WORD b, c; BYTE d[8]; };
std::string wstr8(const WCHAR *w) { return w2u(w); }
}

/* ---- base64 / hex strings ---- */
namespace {
const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
std::string to_base64(const BYTE *d, DWORD n, bool crlf, bool cr)
{
    std::string o; int col = 0;
    for (DWORD i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)d[i] << 16 | (i + 1 < n ? (uint32_t)d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
        o += b64[v >> 18]; o += b64[(v >> 12) & 63]; o += i + 1 < n ? b64[(v >> 6) & 63] : '='; o += i + 2 < n ? b64[v & 63] : '=';
        if (crlf && (col += 4) == 64) { if (cr) o += '\r'; o += '\n'; col = 0; }
    }
    if (crlf && col) { if (cr) o += '\r'; o += '\n'; }
    return o;
}
bool from_base64(const std::string &s, std::vector<unsigned char> &out)
{
    uint32_t acc = 0; int bits = 0;
    for (char c : s) {
        if (c == '=' ) break;
        const char *p = strchr(b64, c);
        if (!p || !c) { if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue; return false; }
        acc = (acc << 6) | (uint32_t)(p - b64); bits += 6;
        if (bits >= 8) { bits -= 8; out.push_back((unsigned char)(acc >> bits)); }
    }
    return true;
}
std::string strip_pem(const std::string &s)
{
    size_t b = s.find("-----BEGIN");
    if (b == std::string::npos) return s;
    size_t e1 = s.find('\n', b); size_t e = s.find("-----END", e1);
    return e1 == std::string::npos ? s : s.substr(e1 + 1, e == std::string::npos ? std::string::npos : e - e1 - 1);
}
BOOL encode_string(const BYTE *d, DWORD n, DWORD flags, std::string &o)
{
    DWORD type = flags & 0xffff; bool nocrlf = flags & 0x40000000, nocr = flags & 0x80000000;
    switch (type) {
    case 0: o = "-----BEGIN CERTIFICATE-----\r\n" + to_base64(d, n, true, true) + "-----END CERTIFICATE-----\r\n"; break;
    case 1: o = to_base64(d, n, !nocrlf, !nocr); break;
    case 3: o = "-----BEGIN NEW CERTIFICATE REQUEST-----\r\n" + to_base64(d, n, true, true) + "-----END NEW CERTIFICATE REQUEST-----\r\n"; break;
    case 9: o = "-----BEGIN X509 CRL-----\r\n" + to_base64(d, n, true, true) + "-----END X509 CRL-----\r\n"; break;
    case 0xc: { char b[3]; for (DWORD i = 0; i < n; i++) { snprintf(b, sizeof b, "%02x", d[i]); o += b; } if (!nocrlf) o += nocr ? "\n" : "\r\n"; break; }
    case 4: {
        char b[4];
        for (DWORD i = 0; i < n; i++) { snprintf(b, sizeof b, "%02x", d[i]); o += b; if (i + 1 < n) o += (i % 16 == 15) ? "\r\n" : (i % 8 == 7 ? "  " : " "); }
        o += "\r\n"; break;
    }
    case 2: o.assign((const char *)d, n); break;
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (nocrlf) { std::string t; for (char c : o) if (c != '\r' && c != '\n') t += c; o = t; }
    return TRUE;
}
BOOL decode_string(const std::string &in, DWORD flags, std::vector<unsigned char> &out, DWORD *used)
{
    DWORD type = flags & 0xffff;
    auto hex = [&](void) {
        int hi = -1;
        for (char c : in) {
            int v = isdigit((unsigned char)c) ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
            if (v < 0) { if (isspace((unsigned char)c)) continue; return false; }
            if (hi < 0) hi = v; else { out.push_back((unsigned char)(hi << 4 | v)); hi = -1; }
        }
        return hi < 0;
    };
    switch (type) {
    case 1: if (used) *used = 1; return from_base64(in, out);
    case 0: case 3: case 9: if (used) *used = type; return from_base64(strip_pem(in), out);
    case 6: if (used) *used = in.find("-----BEGIN") != std::string::npos ? 0 : 1; return from_base64(strip_pem(in), out);   /* BASE64_ANY */
    case 4: case 0xc: case 8: if (used) *used = 0xc; return hex();
    case 2: if (used) *used = 2; out.assign(in.begin(), in.end()); return TRUE;
    case 7: {                                                                                  /* ANY */
        if (from_base64(strip_pem(in), out) && !out.empty()) { if (used) *used = 1; return TRUE; }
        out.assign(in.begin(), in.end()); if (used) *used = 2; return TRUE;
    }
    default: return FALSE;
    }
}
}
static WINAPI BOOL tt_CryptBinaryToStringA(const BYTE *d, DWORD n, DWORD flags, char *out, DWORD *cch)
{
    if (!d || !cch) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string o; if (!encode_string(d, n, flags, o)) return FALSE;
    if (!out) { *cch = (DWORD)o.size() + 1; return TRUE; }
    if (*cch < o.size() + 1) { *cch = (DWORD)o.size() + 1; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    memcpy(out, o.c_str(), o.size() + 1); *cch = (DWORD)o.size();
    return TRUE;
}
static WINAPI BOOL tt_CryptBinaryToStringW(const BYTE *d, DWORD n, DWORD flags, WCHAR *out, DWORD *cch)
{
    if (!d || !cch) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string o; if (!encode_string(d, n, flags, o)) return FALSE;
    if (!out) { *cch = (DWORD)o.size() + 1; return TRUE; }
    if (*cch < o.size() + 1) { *cch = (DWORD)o.size() + 1; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    for (size_t i = 0; i <= o.size(); i++) out[i] = (WCHAR)(unsigned char)o.c_str()[i];
    *cch = (DWORD)o.size();
    return TRUE;
}
static BOOL string_to_binary(const std::string &s, DWORD flags, BYTE *out, DWORD *cb, DWORD *skip, DWORD *used)
{
    if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<unsigned char> v;
    if (!decode_string(s, flags, v, used)) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (skip) *skip = 0;
    if (!out) { *cb = (DWORD)v.size(); return TRUE; }
    if (*cb < v.size()) { *cb = (DWORD)v.size(); tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    memcpy(out, v.data(), v.size()); *cb = (DWORD)v.size();
    return TRUE;
}
static WINAPI BOOL tt_CryptStringToBinaryA(const char *s, DWORD n, DWORD flags, BYTE *out, DWORD *cb, DWORD *skip, DWORD *used)
{
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return string_to_binary(n ? std::string(s, n) : std::string(s), flags, out, cb, skip, used);
}
static WINAPI BOOL tt_CryptStringToBinaryW(const WCHAR *s, DWORD n, DWORD flags, BYTE *out, DWORD *cb, DWORD *skip, DWORD *used)
{
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string a; size_t len = n ? n : tt_wcslen(s);
    for (size_t i = 0; i < len; i++) a += s[i] < 128 ? (char)s[i] : '?';
    return string_to_binary(a, flags, out, cb, skip, used);
}
/* ---- DPAPI: AES-256-GCM with a per-prefix key ---- */
namespace {
struct DATA_BLOB_ { DWORD cbData; BYTE *pbData; };
bool dpapi_key(unsigned char key[32])
{
    static unsigned char k[32]; static bool have;
    static pthread_mutex_t l = PTHREAD_MUTEX_INITIALIZER;
    tt::ScopedLock g(l);
    if (!have) {
        std::string path = std::string(tt_prefix) + "/dpapi.key";
        int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd >= 0) { have = read(fd, k, 32) == 32; close(fd); }
        if (!have) {
            if (getrandom(k, 32, 0) != 32) return false;
            fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            if (fd < 0) return false;
            have = write(fd, k, 32) == 32; close(fd);
        }
    }
    memcpy(key, k, 32);
    return have;
}
}
bool tt_dpapi_key(unsigned char key[32]) { return dpapi_key(key); }   /* the credential manager's file store (credman.cpp) */
/* sealing for other modules (persisted private keys): nonce[12] | tag[16] | AES-256-GCM ciphertext */
namespace cr {
bool dpapi_seal(const BYTE *in, size_t n, std::vector<BYTE> &out)
{
    unsigned char key[32];
    if (!dpapi_key(key)) return false;
    out.resize(28 + n);
    if (getrandom(out.data(), 12, 0) != 12) return false;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0;
    bool ok = EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, out.data()) && EVP_EncryptUpdate(c, out.data() + 28, &l, in, (int)n) &&
              EVP_EncryptFinal_ex(c, out.data() + 28 + l, &l) && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out.data() + 12);
    EVP_CIPHER_CTX_free(c); OPENSSL_cleanse(key, 32);
    return ok;
}
bool dpapi_open(const BYTE *in, size_t n, std::vector<BYTE> &out)
{
    unsigned char key[32];
    if (n < 28 || !dpapi_key(key)) return false;
    out.resize(n - 28);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, l2 = 0;
    bool ok = EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, in) && EVP_DecryptUpdate(c, out.data(), &l, in + 28, (int)(n - 28)) &&
              EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(in + 12)) && EVP_DecryptFinal_ex(c, out.data() + l, &l2);
    EVP_CIPHER_CTX_free(c); OPENSSL_cleanse(key, 32);
    if (!ok) { OPENSSL_cleanse(out.data(), out.size()); out.clear(); }
    return ok;
}
}
/* blob: "TTDP" | u32 desc bytes | desc (UTF-16) | nonce[12] | tag[16] | ciphertext; header and entropy are authenticated */
static WINAPI BOOL tt_CryptProtectData(DATA_BLOB_ *in, const WCHAR *desc, DATA_BLOB_ *entropy, void *res, void *prompt, DWORD flags, DATA_BLOB_ *out)
{
    (void)res; (void)prompt; (void)flags;
    unsigned char key[32];
    if (!in || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!dpapi_key(key)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    DWORD dl = desc ? (DWORD)(tt_wcslen(desc) + 1) * 2 : 0, hdr = 8 + dl, total = hdr + 12 + 16 + in->cbData;
    BYTE *b = (BYTE *)tt_local_alloc(total, false);
    memcpy(b, "TTDP", 4); memcpy(b + 4, &dl, 4); if (dl) memcpy(b + 8, desc, dl);
    BYTE *nonce = b + hdr, *tag = nonce + 12, *ct = tag + 16;
    if (getrandom(nonce, 12, 0) != 12) { tt_heap_free(b); return FALSE; }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l;
    int ok = EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) && EVP_EncryptUpdate(c, NULL, &l, b, (int)hdr);
    if (ok && entropy && entropy->cbData) ok = EVP_EncryptUpdate(c, NULL, &l, entropy->pbData, (int)entropy->cbData);
    ok = ok && EVP_EncryptUpdate(c, ct, &l, in->pbData, (int)in->cbData) && EVP_EncryptFinal_ex(c, ct + l, &l) && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(c); OPENSSL_cleanse(key, 32);
    if (!ok) { tt_heap_free(b); tt_set_last_error(NTE_BAD_KEY_); return FALSE; }
    out->cbData = total; out->pbData = b;
    return TRUE;
}
static WINAPI BOOL tt_CryptUnprotectData(DATA_BLOB_ *in, WCHAR **desc, DATA_BLOB_ *entropy, void *res, void *prompt, DWORD flags, DATA_BLOB_ *out)
{
    (void)res; (void)prompt; (void)flags;
    unsigned char key[32];
    if (!in || !out || !in->pbData || in->cbData < 36 || memcmp(in->pbData, "TTDP", 4)) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    DWORD dl; memcpy(&dl, in->pbData + 4, 4);
    DWORD hdr = 8 + dl;
    if (dl > in->cbData || hdr + 28 > in->cbData) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (!dpapi_key(key)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    BYTE *nonce = in->pbData + hdr, *tag = nonce + 12, *ct = tag + 16; DWORD clen = in->cbData - hdr - 28;
    BYTE *p = (BYTE *)tt_local_alloc(clen ? clen : 1, false);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, l2 = 0;
    int ok = EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) && EVP_DecryptUpdate(c, NULL, &l, in->pbData, (int)hdr);
    if (ok && entropy && entropy->cbData) ok = EVP_DecryptUpdate(c, NULL, &l, entropy->pbData, (int)entropy->cbData);
    ok = ok && EVP_DecryptUpdate(c, p, &l, ct, (int)clen) && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) && EVP_DecryptFinal_ex(c, p + l, &l2);
    EVP_CIPHER_CTX_free(c); OPENSSL_cleanse(key, 32);
    if (!ok) { tt_heap_free(p); tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    out->cbData = clen; out->pbData = p;
    if (desc) { *desc = (WCHAR *)tt_local_alloc(dl ? dl : 2, true); if (dl) memcpy(*desc, in->pbData + 8, dl); }
    return TRUE;
}
/* CryptProtectMemory: AES-256-CBC in place under a key of the process (SAME_PROCESS), or of the
 * prefix's DPAPI key (CROSS_PROCESS, SAME_LOGON: the same user's other processes can undo it) */
namespace {
pthread_once_t pm_once = PTHREAD_ONCE_INIT;
unsigned char pm_process_key[32];
void pm_init() { if (getrandom(pm_process_key, 32, 0) != 32) RAND_bytes(pm_process_key, 32); }
BOOL protect_memory(void *p, DWORD n, DWORD flags, bool enc)
{
    if (flags > 2 /* SAME_PROCESS 0, CROSS_PROCESS 1, SAME_LOGON 2 */) return fail(ERROR_INVALID_PARAMETER);
    if (n % 16) return fail(ERROR_INVALID_PARAMETER);   /* CRYPTPROTECTMEMORY_BLOCK_SIZE */
    if (!n) return TRUE;
    if (!p) return fail(ERROR_INVALID_PARAMETER);
    unsigned char key[32], iv[16];
    if (!flags) { pthread_once(&pm_once, pm_init); memcpy(key, pm_process_key, 32); }
    else {
        unsigned char base[32]; unsigned l = 32;
        if (!dpapi_key(base)) return fail(ERROR_ACCESS_DENIED);
        const char *label = flags == 1 ? "CryptProtectMemory cross-process" : "CryptProtectMemory same-logon";
        HMAC(EVP_sha256(), base, 32, (const unsigned char *)label, strlen(label), key, &l);
        OPENSSL_cleanse(base, 32);
    }
    unsigned l2 = 32; unsigned char ivh[32];
    HMAC(EVP_sha256(), key, 32, (const unsigned char *)"iv", 2, ivh, &l2);
    memcpy(iv, ivh, 16);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int o1 = 0, o2 = 0;
    bool ok = c && EVP_CipherInit_ex(c, EVP_aes_256_cbc(), NULL, key, iv, enc) && EVP_CIPHER_CTX_set_padding(c, 0) &&
              EVP_CipherUpdate(c, (unsigned char *)p, &o1, (const unsigned char *)p, (int)n) && EVP_CipherFinal_ex(c, (unsigned char *)p + o1, &o2);
    EVP_CIPHER_CTX_free(c); OPENSSL_cleanse(key, 32);
    return ok ? TRUE : fail(ERROR_INVALID_PARAMETER);
}
}
static WINAPI BOOL tt_CryptProtectMemory(void *p, DWORD n, DWORD flags) { return protect_memory(p, n, flags, true); }
static WINAPI BOOL tt_CryptUnprotectMemory(void *p, DWORD n, DWORD flags) { return protect_memory(p, n, flags, false); }
/* ================================================================== Authenticode and PKCS#7 messages */
/* WinVerifyTrust checks a PE file's embedded signature: the image hash (the file without its
 * checksum, its security directory entry and the signature) against the digest in the signed
 * SpcIndirectDataContent, the signer's messageDigest attribute against that content, and the
 * signature over the authenticated attributes. The chain to a trusted root is checked against
 * the host's CA store but not enforced: the roots Windows uses for code signing are mostly not
 * in Linux CA bundles. CryptQueryObject and CryptMsgGetParam expose the signature the way
 * programs read the publisher (signer info, certificates). */
namespace {
struct encode_msg;
/* detached: CMSG_DETACHED_FLAG at CryptMsgOpenToDecode; after the message's final update, further
 * updates carry the signed content (content_done after its final one) */
struct crypt_msg { DWORD magic = 0x4D534743; LONG refs = 1; PKCS7 *p7 = nullptr; std::vector<unsigned char> der; encode_msg *enc = nullptr;
                   bool detached = false, content_done = false; std::vector<unsigned char> content; };
crypt_msg *as_msg(void *h) { crypt_msg *m = (crypt_msg *)h; return m && m->magic == 0x4D534743 ? m : nullptr; }
crypt_msg *msg_from_der(const unsigned char *d, size_t n)
{
    const unsigned char *p = d;
    PKCS7 *p7 = d2i_PKCS7(NULL, &p, (long)n);
    if (!p7) return nullptr;
    if (!PKCS7_type_is_signed(p7)) { PKCS7_free(p7); return nullptr; }
    crypt_msg *m = new crypt_msg;
    m->p7 = p7; m->der.assign(d, d + n);
    return m;
}
uint32_t rd32(const std::vector<unsigned char> &f, size_t o) { return o + 4 <= f.size() ? (uint32_t)f[o] | f[o + 1] << 8 | f[o + 2] << 16 | (uint32_t)f[o + 3] << 24 : 0; }
uint16_t rd16(const std::vector<unsigned char> &f, size_t o) { return o + 2 <= f.size() ? (uint16_t)(f[o] | f[o + 1] << 8) : 0; }
/* the PE's security directory: offset of its entry, the certificate table, the PKCS#7 inside */
bool pe_signature(const std::vector<unsigned char> &f, size_t *dir, uint32_t *off, uint32_t *len, std::vector<unsigned char> *sig)
{
    if (f.size() < 0x40 || f[0] != 'M' || f[1] != 'Z') return false;
    uint32_t pe = rd32(f, 0x3c);
    if ((size_t)pe + 24 + 96 > f.size() || memcmp(&f[pe], "PE\0\0", 4)) return false;
    uint16_t magic = rd16(f, pe + 24);
    size_t dd = pe + 24 + (magic == 0x20b ? 112 : 96);
    *dir = dd + 4 * 8;   /* IMAGE_DIRECTORY_ENTRY_SECURITY */
    *off = rd32(f, *dir); *len = rd32(f, *dir + 4);
    /* the table lies after the headers and inside the file (bug: an offset into the headers made the
     * image hash's ranges wrap; off + len could wrap on 32-bit) */
    if (*dir + 8 > f.size() || !*off || *len < 8 || *len > f.size() || *off > f.size() - *len || *off < *dir + 8) return false;
    uint32_t wl = rd32(f, *off);
    if (rd16(f, *off + 6) != 2 /* WIN_CERT_TYPE_PKCS_SIGNED_DATA */ || wl < 8 || wl > *len) return false;
    if (sig) sig->assign(f.begin() + *off + 8, f.begin() + *off + wl);
    return true;
}
bool pe_image_hash(const std::vector<unsigned char> &f, const EVP_MD *md, std::vector<unsigned char> &out)
{
    size_t dir; uint32_t off, len;
    if (!pe_signature(f, &dir, &off, &len, nullptr)) return false;
    size_t cks = rd32(f, 0x3c) + 24 + 64;   /* OptionalHeader.CheckSum */
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, md, NULL);
    EVP_DigestUpdate(c, f.data(), cks);
    EVP_DigestUpdate(c, f.data() + cks + 4, dir - (cks + 4));
    EVP_DigestUpdate(c, f.data() + dir + 8, off - (dir + 8));
    if ((size_t)off + len < f.size()) EVP_DigestUpdate(c, f.data() + off + len, f.size() - off - len);
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    EVP_DigestFinal_ex(c, h, &hl);
    EVP_MD_CTX_free(c);
    out.assign(h, h + hl);
    return true;
}
/* the signed content: DER of SpcIndirectDataContent (Authenticode) or the data octets */
bool signed_content(PKCS7 *p7, std::vector<unsigned char> &der, bool *whole = nullptr)
{
    PKCS7 *c = p7->d.sign->contents;
    if (!c) return false;
    if (whole) *whole = true;   /* digest over all the bytes (CMS: an OCTET STRING), or over the SEQUENCE's value (Authenticode) */
    if (c->d.other && c->d.other->type == V_ASN1_OCTET_STRING && !PKCS7_type_is_data(c)) {
        ASN1_STRING *o = c->d.other->value.octet_string;
        der.assign(ASN1_STRING_get0_data(o), ASN1_STRING_get0_data(o) + asn1_len(o));
        return true;
    }
    if (PKCS7_type_is_data(c) && c->d.data) { der.assign(ASN1_STRING_get0_data(c->d.data), ASN1_STRING_get0_data(c->d.data) + asn1_len(c->d.data)); return true; }
    if (c->d.other && c->d.other->type == V_ASN1_SEQUENCE) {
        ASN1_STRING *s = c->d.other->value.sequence;
        der.assign(ASN1_STRING_get0_data(s), ASN1_STRING_get0_data(s) + asn1_len(s));
        if (whole) *whole = false;
        return true;
    }
    return false;
}
/* SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue, messageDigest DigestInfo } */
bool indirect_digest(const std::vector<unsigned char> &der, const EVP_MD **md, std::vector<unsigned char> &dig)
{
    const unsigned char *p = der.data(), *end = p + der.size();
    long l; int tag, cls;
    if (ASN1_get_object(&p, &l, &tag, &cls, end - p) & 0x80 || tag != V_ASN1_SEQUENCE) return false;
    const unsigned char *q = p;   /* first element: skip */
    if (ASN1_get_object(&q, &l, &tag, &cls, end - q) & 0x80) return false;
    q += l;
    if (ASN1_get_object(&q, &l, &tag, &cls, end - q) & 0x80 || tag != V_ASN1_SEQUENCE) return false;   /* DigestInfo */
    const unsigned char *di_end = q + l;
    X509_ALGOR *alg = d2i_X509_ALGOR(NULL, &q, di_end - q);
    if (!alg) return false;
    const ASN1_OBJECT *obj; X509_ALGOR_get0(&obj, NULL, NULL, alg);
    *md = EVP_get_digestbyobj(obj);
    X509_ALGOR_free(alg);
    ASN1_OCTET_STRING *os = d2i_ASN1_OCTET_STRING(NULL, &q, di_end - q);
    if (!os || !*md) { ASN1_OCTET_STRING_free(os); return false; }
    dig.assign(ASN1_STRING_get0_data(os), ASN1_STRING_get0_data(os) + asn1_len(os));
    ASN1_OCTET_STRING_free(os);
    return true;
}
/* the signer's checks: messageDigest over the content's value bytes, signature over the attributes */
long verify_signer(PKCS7 *p7, const std::vector<unsigned char> &content, bool whole, X509 **signer_out)
{
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(p7);
    if (!sis || sk_PKCS7_SIGNER_INFO_num(sis) < 1) return 0x800B0100;   /* TRUST_E_NOSIGNATURE */
    PKCS7_SIGNER_INFO *si = sk_PKCS7_SIGNER_INFO_value(sis, 0);
    X509 *signer = X509_find_by_issuer_and_serial(p7->d.sign->cert, si->issuer_and_serial->issuer, si->issuer_and_serial->serial);
    if (!signer) return 0x800B0100;
    if (signer_out) *signer_out = signer;
    const EVP_MD *md = EVP_get_digestbyobj(si->digest_alg->algorithm);
    if (!md) return 0x80096010;
    /* the content's value: without the outer tag and length */
    const unsigned char *p = content.data(); long l = (long)content.size(); int tag, cls;
    if (!whole && ASN1_get_object(&p, &l, &tag, &cls, (long)content.size()) & 0x80) return 0x80096010;
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    EVP_Digest(p, (size_t)l, h, &hl, md, NULL);
    const ASN1_OCTET_STRING *want = PKCS7_digest_from_attributes(si->auth_attr);
    if (!want || (unsigned)asn1_len(want) != hl || memcmp(ASN1_STRING_get0_data(want), h, hl)) return 0x80096010;   /* TRUST_E_BAD_DIGEST */
    unsigned char *abuf = NULL;
    int alen = ASN1_item_i2d((ASN1_VALUE *)si->auth_attr, &abuf, ASN1_ITEM_rptr(PKCS7_ATTR_VERIFY));
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = alen > 0 && EVP_DigestVerifyInit(c, NULL, md, NULL, X509_get0_pubkey(signer)) == 1 &&
             EVP_DigestVerify(c, ASN1_STRING_get0_data(si->enc_digest), (size_t)asn1_len(si->enc_digest), abuf, (size_t)alen) == 1;
    EVP_MD_CTX_free(c);
    OPENSSL_free(abuf);
    return ok ? 0 : 0x80096010;
}
bool read_file_w(const WCHAR *path, std::vector<unsigned char> &out)
{
    std::string w = wstr8(path);
    char *u = tt_win_to_unix(w.c_str());
    if (!u) return false;
    int fd = open(u, O_RDONLY | O_CLOEXEC);
    free(u);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) || st.st_size > (off_t)1 << 31) { close(fd); return false; }
    out.resize((size_t)st.st_size);
    size_t got = 0;
    while (got < out.size()) { ssize_t r = read(fd, out.data() + got, out.size() - got); if (r <= 0) break; got += (size_t)r; }
    close(fd);
    out.resize(got);
    return true;
}
/* WinVerifyTrust on one file: 0 or a TRUST_E_* code */
long verify_pe(const std::vector<unsigned char> &f, const std::string &name)
{
    size_t dir; uint32_t off, len; std::vector<unsigned char> sig;
    if (!pe_signature(f, &dir, &off, &len, &sig)) return 0x800B0100;   /* TRUST_E_NOSIGNATURE */
    crypt_msg *m = msg_from_der(sig.data(), sig.size());
    if (!m) return 0x80096010;
    std::vector<unsigned char> content, want, have;
    const EVP_MD *md = nullptr;
    long r = 0;
    bool whole = true;
    if (!signed_content(m->p7, content, &whole) || !indirect_digest(content, &md, want)) r = 0x80096010;
    else if (!pe_image_hash(f, md, have) || have != want) r = 0x80096010;   /* the file was changed after signing */
    X509 *signer = nullptr;
    if (!r) r = verify_signer(m->p7, content, whole, &signer);
    if (!r && signer && tt_debug) {   /* the chain: reported, not enforced (see above) */
        X509_STORE *trust = X509_STORE_new();
        void *root = system_store_open("Root");
        for (const CERT_CONTEXT *c : store_certs(root)) { if (X509 *x = cert_x509(c)) X509_STORE_add_cert(trust, x); cert_free(c); }
        store_close(root);
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        X509_STORE_CTX_init(ctx, trust, signer, m->p7->d.sign->cert);
        X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_ANY);
        X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(ctx), X509_V_FLAG_NO_CHECK_TIME);
        int ok = X509_verify_cert(ctx);
        char sub[256]; X509_NAME_oneline(X509_get_subject_name(signer), sub, sizeof sub);
        TT_TRACE("WinVerifyTrust(%s): signed by %s, chain %s\n", name.c_str(), sub, ok == 1 ? "trusted" : X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx)));
        X509_STORE_CTX_free(ctx); X509_STORE_free(trust);
    }
    if (r) TT_TRACE("WinVerifyTrust(%s): %#lx\n", name.c_str(), r);
    PKCS7_free(m->p7); delete m;
    return r;
}
} // namespace

/* Authenticode check of a file Titania itself runs (the VC++ redistributable, src/vcredist.cpp): the
 * WinVerifyTrust checks above, then the signer's chain built from the signature's certificates must
 * end at one of the given roots (DER) and only there, and the signer must allow code signing. The
 * host CA store plays no part. Validity periods are not checked: the signatures are timestamped and
 * outlive their leaf certificates, as on Windows. Returns 0 or a TRUST_E_ and CERT_E_ code; the
 * signer's subject ("/C=US/.../O=Microsoft Corporation/CN=...") goes to subject. */
long tt_authenticode_check_file(const char *unix_path, const unsigned char *const *roots, const size_t *root_lens, int nroots,
                                char *subject, size_t subject_size)
{
    if (subject && subject_size) subject[0] = 0;
    std::vector<unsigned char> f;
    {
        int fd = open(unix_path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return 0x80092003;   /* CRYPT_E_FILE_ERROR */
        struct stat st;
        if (fstat(fd, &st) || st.st_size > (off_t)1 << 31) { close(fd); return 0x80092003; }
        f.resize((size_t)st.st_size);
        size_t got = 0;
        while (got < f.size()) { ssize_t r = read(fd, f.data() + got, f.size() - got); if (r <= 0) break; got += (size_t)r; }
        close(fd);
        if (got != f.size()) return 0x80092003;
    }
    long r = verify_pe(f, unix_path);
    if (r) return r;
    size_t dir; uint32_t off, len; std::vector<unsigned char> sig;
    pe_signature(f, &dir, &off, &len, &sig);
    crypt_msg *m = msg_from_der(sig.data(), sig.size());
    if (!m) return 0x80096010;
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(m->p7);
    PKCS7_SIGNER_INFO *si = sk_PKCS7_SIGNER_INFO_value(sis, 0);
    X509 *signer = X509_find_by_issuer_and_serial(m->p7->d.sign->cert, si->issuer_and_serial->issuer, si->issuer_and_serial->serial);
    X509_STORE *trust = X509_STORE_new();
    for (int i = 0; i < nroots; i++) {
        const unsigned char *p = roots[i];
        if (X509 *x = d2i_X509(NULL, &p, (long)root_lens[i])) { X509_STORE_add_cert(trust, x); X509_free(x); }
    }
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(ctx, trust, signer, m->p7->d.sign->cert);
    X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_ANY);
    X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(ctx), X509_V_FLAG_NO_CHECK_TIME);
    int ok = X509_verify_cert(ctx);
    if (ok != 1) {
        int e = X509_STORE_CTX_get_error(ctx);
        r = e == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY || e == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN ||
            e == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT || e == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT ? 0x800B0109 /* CERT_E_UNTRUSTEDROOT */
                                                                                                  : 0x800B010A; /* CERT_E_CHAINING */
        TT_TRACE("authenticode %s: chain: %s\n", unix_path, X509_verify_cert_error_string(e));
    } else {
        /* code signing: no extended key usage at all, or one that lists it */
        uint32_t xku = X509_get_extended_key_usage(signer);
        if (!(xku & XKU_CODE_SIGN)) r = 0x800B0110;   /* CERT_E_WRONG_USAGE */
    }
    if (subject && subject_size) X509_NAME_oneline(X509_get_subject_name(signer), subject, (int)subject_size);
    X509_STORE_CTX_free(ctx); X509_STORE_free(trust);
    PKCS7_free(m->p7); delete m;
    return r;
}

namespace {

struct ATTR_ { char *pszObjId; DWORD cValue; BLOB_ *rgValue; };
struct ATTRS_ { DWORD cAttr; ATTR_ *rgAttr; };
struct SIGNER_INFO_ { DWORD dwVersion; BLOB_ Issuer, SerialNumber; ALGID_ HashAlgorithm, HashEncryptionAlgorithm; BLOB_ EncryptedHash; ATTRS_ AuthAttrs, UnauthAttrs; };
std::string oid_text(const ASN1_OBJECT *o) { char b[128]; OBJ_obj2txt(b, sizeof b, o, 1); return b; }
void pack_blob(packer &pk, BLOB_ *b, const unsigned char *d, size_t n) { BYTE *p = pk.bytes(d, n); if (b) { b->cbData = (DWORD)n; b->pbData = p; } }
std::vector<unsigned char> le_serial(const ASN1_INTEGER *sn)
{
    BIGNUM *bn = ASN1_INTEGER_to_BN(sn, NULL);
    std::vector<unsigned char> s(BN_num_bytes(bn) ? BN_num_bytes(bn) : 1);
    BN_bn2bin(bn, s.data()); BN_free(bn);
    if (s[0] & 0x80) s.insert(s.begin(), 0);
    return std::vector<unsigned char>(s.rbegin(), s.rend());
}
void pack_algid(packer &pk, ALGID_ *a, const X509_ALGOR *alg)
{
    const ASN1_OBJECT *o; int pt; const void *pv; X509_ALGOR_get0(&o, &pt, &pv, alg);
    char *s = pk.str(oid_text(o));
    std::vector<unsigned char> par;
    if (pt != V_ASN1_UNDEF) {
        ASN1_TYPE *t = ASN1_TYPE_new(); ASN1_TYPE_set1(t, pt, pv);
        unsigned char *d = NULL; int n = i2d_ASN1_TYPE(t, &d);
        if (n > 0) par.assign(d, d + n);
        OPENSSL_free(d); ASN1_TYPE_free(t);
    }
    BYTE *pp = par.empty() ? nullptr : pk.bytes(par.data(), par.size());
    if (a) { a->pszObjId = s; a->Parameters.cbData = (DWORD)par.size(); a->Parameters.pbData = pp; }
}
void pack_attrs(packer &pk, ATTRS_ *out, STACK_OF(X509_ATTRIBUTE) *attrs)
{
    int n = attrs ? sk_X509_ATTRIBUTE_num(attrs) : 0;
    ATTR_ *arr = (ATTR_ *)pk.take(sizeof(ATTR_) * (n ? n : 1), sizeof(void *));
    if (out) { out->cAttr = (DWORD)n; out->rgAttr = n ? arr : nullptr; }
    for (int i = 0; i < n; i++) {
        X509_ATTRIBUTE *a = sk_X509_ATTRIBUTE_value(attrs, i);
        int nv = X509_ATTRIBUTE_count(a);
        char *oid = pk.str(oid_text(X509_ATTRIBUTE_get0_object(a)));
        BLOB_ *vals = (BLOB_ *)pk.take(sizeof(BLOB_) * (nv ? nv : 1), sizeof(void *));
        if (arr) { arr[i].pszObjId = oid; arr[i].cValue = (DWORD)nv; arr[i].rgValue = vals; }
        for (int k = 0; k < nv; k++) {
            unsigned char *d = NULL; int dl = i2d_ASN1_TYPE(X509_ATTRIBUTE_get0_type(a, k), &d);
            pack_blob(pk, vals ? &vals[k] : nullptr, d, dl > 0 ? (size_t)dl : 0);
            OPENSSL_free(d);
        }
    }
}
size_t pack_signer_info(packer &pk, PKCS7_SIGNER_INFO *si)
{
    SIGNER_INFO_ *s = (SIGNER_INFO_ *)pk.take(sizeof(SIGNER_INFO_), sizeof(void *));
    if (s) memset(s, 0, sizeof *s);
    if (s) s->dwVersion = (DWORD)ASN1_INTEGER_get(si->version);
    unsigned char *d = NULL; int dl = i2d_X509_NAME(si->issuer_and_serial->issuer, &d);
    pack_blob(pk, s ? &s->Issuer : nullptr, d, dl > 0 ? (size_t)dl : 0); OPENSSL_free(d);
    std::vector<unsigned char> sn = le_serial(si->issuer_and_serial->serial);
    pack_blob(pk, s ? &s->SerialNumber : nullptr, sn.data(), sn.size());
    pack_algid(pk, s ? &s->HashAlgorithm : nullptr, si->digest_alg);
    pack_algid(pk, s ? &s->HashEncryptionAlgorithm : nullptr, si->digest_enc_alg);
    pack_blob(pk, s ? &s->EncryptedHash : nullptr, ASN1_STRING_get0_data(si->enc_digest), (size_t)asn1_len(si->enc_digest));
    pack_attrs(pk, s ? &s->AuthAttrs : nullptr, si->auth_attr);
    pack_attrs(pk, s ? &s->UnauthAttrs : nullptr, si->unauth_attr);
    return pk.pos;
}
size_t pack_signer_cert_info(packer &pk, PKCS7_SIGNER_INFO *si)
{
    CERT_INFO_ *ci = (CERT_INFO_ *)pk.take(sizeof(CERT_INFO_), sizeof(void *));
    if (ci) memset(ci, 0, sizeof *ci);
    unsigned char *d = NULL; int dl = i2d_X509_NAME(si->issuer_and_serial->issuer, &d);
    pack_blob(pk, ci ? &ci->Issuer : nullptr, d, dl > 0 ? (size_t)dl : 0); OPENSSL_free(d);
    std::vector<unsigned char> sn = le_serial(si->issuer_and_serial->serial);
    pack_blob(pk, ci ? &ci->SerialNumber : nullptr, sn.data(), sn.size());
    return pk.pos;
}
void *store_of_msg(crypt_msg *m)
{
    void *s = store_new_memory();
    STACK_OF(X509) *certs = m->p7->d.sign->cert;
    for (int i = 0; certs && i < sk_X509_num(certs); i++) {
        unsigned char *d = NULL; int dl = i2d_X509(sk_X509_value(certs, i), &d);
        if (dl > 0) store_add_der(s, d, (size_t)dl);
        OPENSSL_free(d);
    }
    return s;
}
} // namespace


/* ---- encoding messages (see CryptMsgOpenToEncode) ---- */
static BOOL encode_get_param(crypt_msg *m, DWORD type, void *buf, DWORD *len);
static BOOL encode_update(crypt_msg *m, const BYTE *d, DWORD n, BOOL final);
static void encode_free(encode_msg *e);
static WINAPI BOOL tt_CryptMsgGetParam(void *h, DWORD type, DWORD index, void *buf, DWORD *len)
{
    crypt_msg *m = as_msg(h);
    if (!m) { tt_set_last_error(E_INVALIDARG_); return FALSE; }
    if (m->enc && (type <= 3 || !m->p7)) return encode_get_param(m, type, buf, len);   /* the rest from the encoded message */
    if (!m->p7) return fail(0x80091004 /* CRYPT_E_INVALID_MSG_TYPE: nothing decoded yet */);
    if (PKCS7_type_is_data(m->p7)) {
        if (type == 1) return fill_out(buf, len, [&](packer &p) { DWORD *d = (DWORD *)p.take(4, 4); if (d) *d = 1; return p.pos; });   /* CMSG_DATA */
        if (type == 2 && m->p7->d.data) return fill_out(buf, len, [&](packer &p) { p.bytes(ASN1_STRING_get0_data(m->p7->d.data), (size_t)asn1_len(m->p7->d.data)); return p.pos; });
        return fail(0x80091004);
    }
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(m->p7);
    int nsig = sis ? sk_PKCS7_SIGNER_INFO_num(sis) : 0;
    STACK_OF(X509) *certs = m->p7->d.sign->cert;
    int ncert = certs ? sk_X509_num(certs) : 0;
    auto dword = [&](DWORD v) { return fill_out(buf, len, [&](packer &p) { DWORD *d = (DWORD *)p.take(4, 4); if (d) *d = v; return p.pos; }); };
    auto bytes = [&](const unsigned char *d, size_t n) { return fill_out(buf, len, [&](packer &p) { p.bytes(d, n); return p.pos; }); };
    switch (type) {
    case 1: return dword(2);                       /* CMSG_TYPE_PARAM: CMSG_SIGNED */
    case 5: return dword((DWORD)nsig);             /* CMSG_SIGNER_COUNT_PARAM */
    case 11: return dword((DWORD)ncert);           /* CMSG_CERT_COUNT_PARAM */
    case 2: { std::vector<unsigned char> c; if (!signed_content(m->p7, c)) break;   /* CMSG_CONTENT_PARAM: the eContent value */
              return bytes(c.data(), c.size()); }
    case 4: { std::string o = oid_text(m->p7->d.sign->contents->type);   /* CMSG_INNER_CONTENT_TYPE_PARAM */
              return bytes((const unsigned char *)o.c_str(), o.size() + 1); }
    case 6: case 7:                                /* CMSG_SIGNER_INFO_PARAM, CMSG_SIGNER_CERT_INFO_PARAM */
        if ((int)index >= nsig) { tt_set_last_error((DWORD)0x80091008 /* CRYPT_E_INVALID_INDEX */); return FALSE; }
        return fill_out(buf, len, [&](packer &p) { PKCS7_SIGNER_INFO *si = sk_PKCS7_SIGNER_INFO_value(sis, (int)index); return type == 6 ? pack_signer_info(p, si) : pack_signer_cert_info(p, si); });
    case 13: { STACK_OF(X509_CRL) *crls = m->p7->d.sign->crl; return dword(crls ? (DWORD)sk_X509_CRL_num(crls) : 0); }   /* CMSG_CRL_COUNT_PARAM */
    case 14: {                                     /* CMSG_CRL_PARAM */
        STACK_OF(X509_CRL) *crls = m->p7->d.sign->crl;
        if (!crls || (int)index >= sk_X509_CRL_num(crls)) { tt_set_last_error((DWORD)0x80091008); return FALSE; }
        unsigned char *d = NULL; int dl = i2d_X509_CRL(sk_X509_CRL_value(crls, (int)index), &d);
        BOOL r = bytes(d, dl > 0 ? (size_t)dl : 0); OPENSSL_free(d); return r;
    }
    case 29: return bytes(m->der.data(), m->der.size());   /* CMSG_ENCODED_MESSAGE */
    case 30: return dword((DWORD)ASN1_INTEGER_get(m->p7->d.sign->version));   /* CMSG_VERSION_PARAM */
    case 39: {                                     /* CMSG_CMS_SIGNER_INFO_PARAM */
        if ((int)index >= nsig) { tt_set_last_error((DWORD)0x80091008); return FALSE; }
        unsigned char *d = NULL; int dl;
        dl = i2d_PKCS7_SIGNER_INFO(sk_PKCS7_SIGNER_INFO_value(sis, (int)index), &d);
        if (dl <= 0) { OPENSSL_free(d); return fail(0x80091001 /* CRYPT_E_MSG_ERROR */); }
        std::vector<BYTE> der(d, d + dl); OPENSSL_free(d);
        return ((BOOL (WINAPI *)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, void *, DWORD *))tt_builtin_lookup("crypt32", "CryptDecodeObjectEx"))(
            0x10001, x509_type(501), der.data(), (DWORD)der.size(), 0, nullptr, buf, len);
    }
    case 12: {                                     /* CMSG_CERT_PARAM */
        if ((int)index >= ncert) { tt_set_last_error((DWORD)0x80091008); return FALSE; }
        unsigned char *d = NULL; int dl = i2d_X509(sk_X509_value(certs, (int)index), &d);
        BOOL r = bytes(d, dl > 0 ? (size_t)dl : 0); OPENSSL_free(d); return r;
    }
    }
    tt_set_last_error((DWORD)0x80091004 /* CRYPT_E_INVALID_MSG_TYPE */);
    return FALSE;
}
static WINAPI BOOL tt_CryptMsgClose(void *h)
{
    crypt_msg *m = as_msg(h);
    if (!m) return TRUE;
    if (__atomic_sub_fetch(&m->refs, 1, __ATOMIC_ACQ_REL) > 0) return TRUE;   /* CryptMsgDuplicate */
    if (m->p7) PKCS7_free(m->p7);
    if (m->enc) encode_free(m->enc);
    m->magic = 0; delete m;
    return TRUE;
}
/* decoding a message given in pieces: CryptMsgOpenToDecode, CryptMsgUpdate (final) */
static WINAPI void *tt_CryptMsgOpenToDecode(DWORD enc, DWORD flags, DWORD type, ULONG_PTR prov, void *recip, void *stream)
{
    (void)type; (void)prov; (void)recip;
    if (!(enc & 0x10000) || stream) { tt_set_last_error(E_INVALIDARG_); return NULL; }   /* PKCS_7_ASN_ENCODING; no streaming */
    crypt_msg *m = new crypt_msg;
    m->detached = flags & 4;   /* CMSG_DETACHED_FLAG */
    return m;
}
static WINAPI void *tt_CryptMsgDuplicate(void *h)
{
    crypt_msg *m = as_msg(h);
    if (m) __atomic_add_fetch(&m->refs, 1, __ATOMIC_ACQ_REL);
    return m;
}
static WINAPI BOOL tt_CryptMsgUpdate(void *h, const BYTE *d, DWORD n, BOOL final)
{
    crypt_msg *m = as_msg(h);
    if (!m) return fail(E_INVALIDARG_);
    if (m->enc) return encode_update(m, d, n, final);
    if (n && !d) return fail(E_INVALIDARG_);
    if (m->p7) {   /* the content of a detached signature */
        if (!m->detached || m->content_done) return fail(0x80091001 /* CRYPT_E_MSG_ERROR: already decoded */);
        m->content.insert(m->content.end(), d, d + n);
        m->content_done = final;
        return TRUE;
    }
    m->der.insert(m->der.end(), d, d + n);
    if (!final) return TRUE;
    const unsigned char *p = m->der.data();
    m->p7 = d2i_PKCS7(NULL, &p, (long)m->der.size());
    if (!m->p7 || (!PKCS7_type_is_signed(m->p7) && !PKCS7_type_is_data(m->p7))) { if (m->p7) PKCS7_free(m->p7); m->p7 = nullptr; tt_set_last_error((DWORD)0x8009310B /* CRYPT_E_ASN1_BADTAG */); return FALSE; }
    return TRUE;
}


/* ---- message signatures: CryptMsgControl(VERIFY_SIGNATURE[_EX]), CryptMsgGetAndVerifySigner,
 * CryptVerify[Detached]MessageSignature, CryptGetMessageCertificates, CryptGetMessageSignerCount;
 * signing: CryptSignMessage and CryptMsgOpenToEncode (data, signed) ---- */
namespace {
constexpr DWORD CRYPT_E_HASH_VALUE_ = 0x80091007, CRYPT_E_SIGNER_NOT_FOUND_ = 0x8009100E, CRYPT_E_INVALID_INDEX_ = 0x80091008,
                CRYPT_E_CONTROL_TYPE_ = 0x8009100C, CRYPT_E_INVALID_MSG_TYPE_ = 0x80091004, CRYPT_E_NO_SIGNER_ = 0x8009200E,
                CRYPT_E_NO_TRUSTED_SIGNER_ = 0x8009202B, CRYPT_E_MSG_ERROR_ = 0x80091001;
/* the signer's checks with a given public key: the messageDigest attribute (or the content's digest
 * without attributes) and the signature. A detached signature's content comes from the message's
 * content updates. */
DWORD verify_signer_key(crypt_msg *m, int index, EVP_PKEY *key)
{
    PKCS7 *p7 = m->p7;
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(p7);
    if (!sis || index < 0 || index >= sk_PKCS7_SIGNER_INFO_num(sis)) return CRYPT_E_INVALID_INDEX_;
    PKCS7_SIGNER_INFO *si = sk_PKCS7_SIGNER_INFO_value(sis, index);
    const EVP_MD *md = EVP_get_digestbyobj(si->digest_alg->algorithm);
    if (!md) return NTE_BAD_ALGID_;
    std::vector<unsigned char> content; bool whole = true;
    if (PKCS7_get_detached(p7)) {
        if (!m->detached || !m->content_done) return CRYPT_E_MSG_ERROR_;   /* no content given */
        content = m->content;
    } else signed_content(p7, content, &whole);
    const unsigned char *p = content.data(); long l = (long)content.size(); int tag, cls;
    if (!whole && ASN1_get_object(&p, &l, &tag, &cls, (long)content.size()) & 0x80) return CRYPT_E_HASH_VALUE_;
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    EVP_Digest(p, (size_t)l, h, &hl, md, NULL);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok;
    if (si->auth_attr && sk_X509_ATTRIBUTE_num(si->auth_attr)) {
        const ASN1_OCTET_STRING *want = PKCS7_digest_from_attributes(si->auth_attr);
        if (!want || (unsigned)asn1_len(want) != hl || memcmp(ASN1_STRING_get0_data(want), h, hl)) { EVP_MD_CTX_free(c); return CRYPT_E_HASH_VALUE_; }
        unsigned char *abuf = NULL;
        int alen = ASN1_item_i2d((ASN1_VALUE *)si->auth_attr, &abuf, ASN1_ITEM_rptr(PKCS7_ATTR_VERIFY));
        ok = alen > 0 && EVP_DigestVerifyInit(c, NULL, md, NULL, key) == 1 &&
             EVP_DigestVerify(c, ASN1_STRING_get0_data(si->enc_digest), (size_t)asn1_len(si->enc_digest), abuf, (size_t)alen) == 1;
        OPENSSL_free(abuf);
    } else ok = EVP_DigestVerifyInit(c, NULL, md, NULL, key) == 1 &&
                EVP_DigestVerify(c, ASN1_STRING_get0_data(si->enc_digest), (size_t)asn1_len(si->enc_digest), p, (size_t)l) == 1;
    EVP_MD_CTX_free(c);
    return ok ? 0 : NTE_BAD_SIGNATURE_;
}
DWORD verify_signer_cert(crypt_msg *m, int index, const CERT_CONTEXT *c)
{
    EVP_PKEY *k = pkey_from_spki(&c->pCertInfo->SubjectPublicKeyInfo);
    if (!k) return NTE_BAD_ALGID_;
    DWORD err = verify_signer_key(m, index, k);
    EVP_PKEY_free(k);
    return err;
}
bool same_serial(const BYTE *a, DWORD na, const BYTE *b, DWORD nb)   /* little-endian, ignoring high zero bytes */
{
    while (na && !a[na - 1]) na--;
    while (nb && !b[nb - 1]) nb--;
    return na == nb && !memcmp(a, b, na);
}
int signer_index_of(PKCS7 *p7, const CERT_INFO *ci)
{
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(p7);
    for (int i = 0; sis && i < sk_PKCS7_SIGNER_INFO_num(sis); i++) {
        PKCS7_SIGNER_INFO *si = sk_PKCS7_SIGNER_INFO_value(sis, i);
        unsigned char *d = NULL; int dl = i2d_X509_NAME(si->issuer_and_serial->issuer, &d);
        std::vector<unsigned char> sn = le_serial(si->issuer_and_serial->serial);
        bool m = dl > 0 && (DWORD)dl == ci->Issuer.cbData && !memcmp(d, ci->Issuer.pbData, (size_t)dl) &&
                 same_serial(sn.data(), (DWORD)sn.size(), ci->SerialNumber.pbData, ci->SerialNumber.cbData);
        OPENSSL_free(d);
        if (m) return i;
    }
    return -1;
}
/* the signer's CERT_INFO (issuer and serial number) as CMSG_SIGNER_CERT_INFO_PARAM gives it */
bool signer_cert_info(crypt_msg *m, DWORD index, std::vector<BYTE> &ci);
/* the signer's certificate from a store (CertGetSubjectCertificateFromStore), nullptr when none */
const CERT_CONTEXT *signer_cert_in(void *store, const std::vector<BYTE> &ci)
{
    return ((const CERT_CONTEXT *(WINAPI *)(void *, DWORD, const void *))tt_builtin_lookup("crypt32", "CertGetSubjectCertificateFromStore"))(store, 0x10001, ci.data());
}
}
struct VERIFY_EX_PARA_ { DWORD cbSize; ULONG_PTR hCryptProv; DWORD dwSignerIndex, dwSignerType; void *pvSigner; };
struct CHAIN_ELEMENT_ { DWORD cbSize; const CERT_CONTEXT *pCertContext; };
struct SIMPLE_CHAIN_ { DWORD cbSize, dwErrorStatus, dwInfoStatus, cElement; CHAIN_ELEMENT_ **rgpElement; };
struct CHAIN_CONTEXT_ { DWORD cbSize, dwErrorStatus, dwInfoStatus, cChain; SIMPLE_CHAIN_ **rgpChain; };
static WINAPI BOOL tt_CryptMsgControl(void *h, DWORD flags, DWORD ctrl, const void *para)
{
    (void)flags;
    crypt_msg *m = as_msg(h);
    if (!m) return fail(E_INVALIDARG_);
    if (!m->p7 || !PKCS7_type_is_signed(m->p7)) return fail(CRYPT_E_INVALID_MSG_TYPE_);
    DWORD err = 0;
    switch (ctrl) {
    case 1: {   /* CMSG_CTRL_VERIFY_SIGNATURE: the signer's CERT_INFO */
        const CERT_INFO *ci = (const CERT_INFO *)para;
        if (!ci) return fail(E_INVALIDARG_);
        int i = signer_index_of(m->p7, ci);
        if (i < 0) return fail(CRYPT_E_SIGNER_NOT_FOUND_);
        EVP_PKEY *k = pkey_from_spki(&ci->SubjectPublicKeyInfo);
        if (!k) return fail(NTE_BAD_ALGID_);
        err = verify_signer_key(m, i, k);
        EVP_PKEY_free(k);
        break;
    }
    case 19: {   /* CMSG_CTRL_VERIFY_SIGNATURE_EX */
        const VERIFY_EX_PARA_ *v = (const VERIFY_EX_PARA_ *)para;
        if (!v || v->cbSize < sizeof *v || !v->pvSigner) return fail(E_INVALIDARG_);
        const CERT_CONTEXT *c = nullptr;
        if (v->dwSignerType == 2) c = (const CERT_CONTEXT *)v->pvSigner;   /* CMSG_VERIFY_SIGNER_CERT */
        else if (v->dwSignerType == 3) {                                   /* CMSG_VERIFY_SIGNER_CHAIN: its end certificate */
            const CHAIN_CONTEXT_ *ch = (const CHAIN_CONTEXT_ *)v->pvSigner;
            if (ch->cChain && ch->rgpChain[0]->cElement) c = ch->rgpChain[0]->rgpElement[0]->pCertContext;
        } else if (v->dwSignerType != 1) return fail(E_INVALIDARG_);
        EVP_PKEY *k = v->dwSignerType == 1 ? pkey_from_spki((const SPKI *)v->pvSigner) : c ? pkey_from_spki(&c->pCertInfo->SubjectPublicKeyInfo) : nullptr;   /* PUBKEY */
        if (!k) return fail(E_INVALIDARG_);
        err = verify_signer_key(m, (int)v->dwSignerIndex, k);
        EVP_PKEY_free(k);
        break;
    }
    default: return fail(CRYPT_E_CONTROL_TYPE_);
    }
    if (err) return fail(err);
    return TRUE;
}
namespace {
bool signer_cert_info(crypt_msg *m, DWORD index, std::vector<BYTE> &ci)
{
    DWORD l = 0;
    if (!tt_CryptMsgGetParam(m, 7 /* CMSG_SIGNER_CERT_INFO_PARAM */, index, nullptr, &l)) return false;
    ci.resize(l);
    return tt_CryptMsgGetParam(m, 7, index, ci.data(), &l);
}
}
/* CryptMsgGetAndVerifySigner: the first signer (or the one at *index) whose certificate is in the
 * given stores, or among the message's certificates without CMSG_TRUSTED_SIGNER_FLAG, and whose
 * signature verifies (not checked with CMSG_SIGNER_ONLY_FLAG) */
static WINAPI BOOL tt_CryptMsgGetAndVerifySigner(void *h, DWORD nstores, void **stores, DWORD flags, const CERT_CONTEXT **signer, DWORD *index)
{
    if (signer) *signer = nullptr;
    crypt_msg *m = as_msg(h);
    if (!m || (nstores && !stores) || ((flags & 4) && !index)) return fail(E_INVALIDARG_);
    if (!m->p7 || !PKCS7_type_is_signed(m->p7)) return fail(CRYPT_E_INVALID_MSG_TYPE_);
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(m->p7);
    int n = sis ? sk_PKCS7_SIGNER_INFO_num(sis) : 0;
    int first = 0, last = n;
    if (flags & 4 /* CMSG_USE_SIGNER_INDEX_FLAG */) {
        if (*index >= (DWORD)n) return fail(CRYPT_E_INVALID_INDEX_);
        first = (int)*index; last = first + 1;
    }
    void *coll = store_collection();
    for (DWORD i = 0; i < nstores; i++) store_coll_add(coll, stores[i]);
    void *own = nullptr;
    if (!(flags & 1 /* CMSG_TRUSTED_SIGNER_FLAG */)) { own = store_of_msg(m); store_coll_add(coll, own); }
    DWORD err = CRYPT_E_NO_TRUSTED_SIGNER_;
    const CERT_CONTEXT *found = nullptr; int at = -1;
    for (int i = first; i < last && !found; i++) {
        std::vector<BYTE> ci;
        if (!signer_cert_info(m, (DWORD)i, ci)) continue;
        const CERT_CONTEXT *c = signer_cert_in(coll, ci);
        if (!c) continue;
        DWORD e = (flags & 2 /* CMSG_SIGNER_ONLY_FLAG */) ? 0 : verify_signer_cert(m, i, c);
        if (e) { err = e; cert_free(c); continue; }
        found = c; at = i;
    }
    if (own) store_close(own);
    store_close(coll);
    if (!found) return fail(err);
    if (index) *index = (DWORD)at;
    if (signer) *signer = found; else cert_free(found);
    return TRUE;
}
struct VERIFY_MESSAGE_PARA_ { DWORD cbSize, dwMsgAndCertEncodingType; ULONG_PTR hCryptProv; const CERT_CONTEXT *(WINAPI *pfnGetSignerCertificate)(void *, DWORD, CERT_INFO *, void *); void *pvGetArg; };
namespace {
/* the signer at index of a decoded message: its certificate (through pfnGetSignerCertificate or
 * from the message) and the signature; 0 or the error */
DWORD verify_message(const VERIFY_MESSAGE_PARA_ *para, DWORD index, crypt_msg *m, const CERT_CONTEXT **signer)
{
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(m->p7);
    if (!sis || (int)index >= sk_PKCS7_SIGNER_INFO_num(sis)) return CRYPT_E_NO_SIGNER_;
    std::vector<BYTE> ci;
    if (!signer_cert_info(m, index, ci)) return tt_get_last_error();
    void *st = store_of_msg(m);
    const CERT_CONTEXT *sc = para->pfnGetSignerCertificate ? para->pfnGetSignerCertificate(para->pvGetArg, para->dwMsgAndCertEncodingType, (CERT_INFO *)ci.data(), st)
                                                           : signer_cert_in(st, ci);
    store_close(st);
    if (!sc) return E_NOT_FOUND;
    DWORD err = verify_signer_cert(m, (int)index, sc);
    if (!err && signer) *signer = sc; else cert_free(sc);
    return err;
}
bool verify_para_ok(const VERIFY_MESSAGE_PARA_ *para) { return para && para->cbSize == sizeof *para && (para->dwMsgAndCertEncodingType & 0x10000); }
void free_msg(crypt_msg *m) { tt_CryptMsgClose(m); }
}
static WINAPI BOOL tt_CryptVerifyMessageSignature(VERIFY_MESSAGE_PARA_ *para, DWORD index, const BYTE *blob, DWORD n, BYTE *decoded, DWORD *dlen, const CERT_CONTEXT **signer)
{
    if (signer) *signer = nullptr;
    if (!verify_para_ok(para)) { if (dlen) *dlen = 0; return fail(E_INVALIDARG_); }
    crypt_msg *m = blob ? msg_from_der(blob, n) : nullptr;
    if (!m) { if (dlen) *dlen = 0; return fail(n ? E_ASN1_BADTAG : E_ASN1_EOD); }
    const CERT_CONTEXT *sc = nullptr;
    DWORD err = verify_message(para, index, m, &sc);
    if (!err && dlen) {
        std::vector<unsigned char> c; bool whole = true;
        signed_content(m->p7, c, &whole);
        const unsigned char *p = c.data(); long l = (long)c.size(); int tag, cls;
        if (!whole) ASN1_get_object(&p, &l, &tag, &cls, (long)c.size());
        if (!decoded) *dlen = (DWORD)l;
        else if (*dlen < (DWORD)l) { *dlen = (DWORD)l; err = ERROR_MORE_DATA; }
        else { memcpy(decoded, p, (size_t)l); *dlen = (DWORD)l; }
    } else if (err && dlen) *dlen = 0;
    if (!err && signer) *signer = sc; else if (sc) cert_free(sc);
    free_msg(m);
    if (err) return fail(err);
    return TRUE;
}
/* CryptVerifyDetachedMessageSignature: a detached signature over the concatenated pieces */
static WINAPI BOOL tt_CryptVerifyDetachedMessageSignature(VERIFY_MESSAGE_PARA_ *para, DWORD index, const BYTE *blob, DWORD n, DWORD count,
                                                          const BYTE **items, DWORD *sizes, const CERT_CONTEXT **signer)
{
    if (signer) *signer = nullptr;
    if (!verify_para_ok(para) || (count && (!items || !sizes))) return fail(E_INVALIDARG_);
    crypt_msg *m = blob ? msg_from_der(blob, n) : nullptr;
    if (!m) return fail(n ? E_ASN1_BADTAG : E_ASN1_EOD);
    m->detached = m->content_done = true;
    for (DWORD i = 0; i < count; i++) if (items[i]) m->content.insert(m->content.end(), items[i], items[i] + sizes[i]);
    DWORD err = verify_message(para, index, m, signer);
    free_msg(m);
    if (err) return fail(err);
    return TRUE;
}
/* CryptGetMessageSignerCount: the number of signers of a signed message, -1 on failure */
static WINAPI LONG tt_CryptGetMessageSignerCount(DWORD enc, const BYTE *blob, DWORD n)
{
    if (!(enc & 0x10000)) { tt_set_last_error(E_INVALIDARG_); return -1; }
    crypt_msg *m = blob ? msg_from_der(blob, n) : nullptr;
    if (!m) { tt_set_last_error(n && blob ? E_ASN1_BADTAG : E_ASN1_EOD); return -1; }
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(m->p7);
    LONG c = sis ? sk_PKCS7_SIGNER_INFO_num(sis) : 0;
    free_msg(m);
    return c;
}
static WINAPI void *tt_CryptGetMessageCertificates(DWORD enc, ULONG_PTR prov, DWORD flags, const BYTE *blob, DWORD n)
{
    (void)prov; (void)flags;
    BLOB b = { n, (BYTE *)blob };
    return ((void *(WINAPI *)(const char *, DWORD, ULONG_PTR, DWORD, const void *))tt_builtin_lookup("crypt32", "CertOpenStore"))((const char *)5 /* PKCS7 */, enc, 0, 0, &b);
}

/* signing: the signer certificate's private key through CryptAcquireCertificatePrivateKey */
namespace {
EVP_PKEY *signer_key(const CERT_CONTEXT *c, DWORD *err)
{
    typedef BOOL (WINAPI *acq_t)(const CERT_CONTEXT *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *);
    ULONG_PTR h = 0; DWORD spec = 0; BOOL fr = FALSE;
    if (!((acq_t)tt_builtin_lookup("crypt32", "CryptAcquireCertificatePrivateKey"))(c, 0x10000 | 0x40, nullptr, &h, &spec, &fr)) { *err = tt_get_last_error(); return nullptr; }
    EVP_PKEY *k = spec == 0xFFFFFFFF ? ncrypt_key_pkey(h) : capi_prov_key(h, spec);
    if (fr) {
        if (spec == 0xFFFFFFFF) ((LONG (WINAPI *)(ULONG_PTR))tt_builtin_lookup("ncrypt", "NCryptFreeObject"))(h);
        else ((BOOL (WINAPI *)(ULONG_PTR, DWORD))tt_builtin_lookup("advapi32", "CryptReleaseContext"))(h, 0);
    }
    if (!k) *err = NTE_NO_KEY_;
    return k;
}
/* a certificate standing in for the signer of CMSG_SIGNER_ENCODE_INFO: its issuer and serial number
 * (all a SignerInfo names) and public key */
X509 *x509_of_cert_info(const CERT_INFO *ci)
{
    const unsigned char *p = ci->Issuer.pbData;
    X509_NAME *name = d2i_X509_NAME(NULL, &p, (long)ci->Issuer.cbData);
    std::vector<BYTE> be(ci->SerialNumber.pbData, ci->SerialNumber.pbData + ci->SerialNumber.cbData);
    std::reverse(be.begin(), be.end());   /* the INTEGER's content octets as the certificate had them */
    std::vector<BYTE> sder = der_wrap(0x02, be);
    p = sder.data();
    ASN1_INTEGER *sn = be.empty() ? nullptr : d2i_ASN1_INTEGER(NULL, &p, (long)sder.size());
    X509 *x = name && sn ? X509_new() : nullptr;
    if (x && (!X509_set_issuer_name(x, name) || !X509_set_serialNumber(x, sn))) { X509_free(x); x = nullptr; }
    if (x) if (EVP_PKEY *k = pkey_from_spki(&ci->SubjectPublicKeyInfo)) { X509_set_pubkey(x, k); EVP_PKEY_free(k); }
    X509_NAME_free(name); ASN1_INTEGER_free(sn);
    return x;
}
/* CRYPT_ATTRIBUTEs as X509_ATTRIBUTEs (Attribute ::= SEQUENCE { type OID, values SET OF ANY }) */
bool add_attrs(STACK_OF(X509_ATTRIBUTE) **sk, DWORD n, const ATTR *a)
{
    for (DWORD i = 0; i < n; i++) {
        if (!a[i].pszObjId || (a[i].cValue && !a[i].rgValue)) return false;
        std::vector<BYTE> set, seq = der_oid(a[i].pszObjId);
        if (seq.empty()) return false;
        for (DWORD j = 0; j < a[i].cValue; j++) set.insert(set.end(), a[i].rgValue[j].pbData, a[i].rgValue[j].pbData + a[i].rgValue[j].cbData);
        der_put(seq, 0x31, set);
        std::vector<BYTE> der = der_wrap(0x30, seq);
        const unsigned char *p = der.data();
        X509_ATTRIBUTE *x = d2i_X509_ATTRIBUTE(NULL, &p, (long)der.size());
        if (!x || p != der.data() + der.size()) { X509_ATTRIBUTE_free(x); return false; }
        bool ok = X509at_add1_attr(sk, x);
        X509_ATTRIBUTE_free(x);
        if (!ok) return false;
    }
    return true;
}
/* what a signed message holds besides the content */
struct sign_spec {
    X509 *signer = nullptr;         /* borrowed; nullptr: no signer */
    EVP_PKEY *key = nullptr;        /* borrowed */
    const char *hash_oid = nullptr;
    std::vector<X509 *> certs;      /* borrowed */
    std::vector<X509_CRL *> crls;   /* borrowed */
    DWORD nauth = 0, nunauth = 0; const ATTR *auth = nullptr, *unauth = nullptr;
};
/* a PKCS#7 SignedData of data. As on Windows, the signature covers the content directly unless the
 * caller gives authenticated attributes; then contentType and messageDigest join them. */
bool sign_pkcs7(const sign_spec &s, const BYTE *data, size_t n, bool detached, std::vector<BYTE> &out, DWORD *err)
{
    const EVP_MD *md = s.signer ? md_of_oid(s.hash_oid) : nullptr;
    if (s.signer && !md) { *err = NTE_BAD_ALGID_; return false; }
    PKCS7 *p7 = PKCS7_new();
    PKCS7_set_type(p7, NID_pkcs7_signed);
    PKCS7_content_new(p7, NID_pkcs7_data);
    PKCS7_SIGNER_INFO *si = nullptr;
    bool own_time = false;
    if (s.signer) {
        si = PKCS7_add_signature(p7, s.signer, s.key, md);
        if (!si) { PKCS7_free(p7); *err = NTE_BAD_KEY_; return false; }
        if (!add_attrs(&si->auth_attr, s.nauth, s.auth) || !add_attrs(&si->unauth_attr, s.nunauth, s.unauth)) { PKCS7_free(p7); *err = E_INVALIDARG_; return false; }
        own_time = PKCS7_get_signed_attribute(si, NID_pkcs9_signingTime);
        if (s.nauth) {
            if (!PKCS7_get_signed_attribute(si, NID_pkcs9_contentType)) PKCS7_add_signed_attribute(si, NID_pkcs9_contentType, V_ASN1_OBJECT, OBJ_nid2obj(NID_pkcs7_data));
            PKCS7_add1_attrib_digest(si, nullptr, 0);   /* the value comes at PKCS7_dataFinal */
        }
    }
    for (X509 *c : s.certs) PKCS7_add_certificate(p7, c);
    for (X509_CRL *c : s.crls) PKCS7_add_crl(p7, c);
    if (detached) PKCS7_set_detached(p7, 1);
    BIO *b = PKCS7_dataInit(p7, NULL);
    bool ok = b && (!n || BIO_write(b, data, (int)n) == (int)n) && PKCS7_dataFinal(p7, b);
    BIO_free_all(b);
    /* OpenSSL adds a signingTime the caller did not ask for: drop it and sign the attributes again */
    int t = ok && si && !own_time ? X509at_get_attr_by_NID(si->auth_attr, NID_pkcs9_signingTime, -1) : -1;
    if (t >= 0) { X509_ATTRIBUTE_free(X509at_delete_attr(si->auth_attr, t)); ok = PKCS7_SIGNER_INFO_sign(si) == 1; }
    unsigned char *der = NULL; int l = ok ? i2d_PKCS7(p7, &der) : 0;
    if (l > 0) out.assign(der, der + l); else ok = false;
    OPENSSL_free(der); PKCS7_free(p7);
    if (!ok) *err = NTE_BAD_KEY_;
    return ok;
}
}
struct SIGN_MESSAGE_PARA_ { DWORD cbSize, dwMsgEncodingType; const CERT_CONTEXT *pSigningCert; ALGID HashAlgorithm; void *pvHashAuxInfo; DWORD cMsgCert; const CERT_CONTEXT **rgpMsgCert;
                            DWORD cMsgCrl; const CRL_CONTEXT **rgpMsgCrl; DWORD cAuthAttr; ATTR *rgAuthAttr; DWORD cUnauthAttr; ATTR *rgUnauthAttr; DWORD dwFlags, dwInnerContentType; };
static WINAPI BOOL tt_CryptSignMessage(SIGN_MESSAGE_PARA_ *para, BOOL detached, DWORD count, const BYTE **items, DWORD *sizes, BYTE *out, DWORD *len)
{
    if (!para || !len) return fail(E_INVALIDARG_);
    if (para->cbSize != offsetof(SIGN_MESSAGE_PARA_, dwFlags) && para->cbSize != sizeof *para) return fail(E_INVALIDARG_);
    if (!(para->dwMsgEncodingType & 0x10000)) return fail(E_INVALIDARG_);
    if (!detached && count > 1) return fail(E_INVALIDARG_);
    if ((count && (!items || !sizes)) || (para->cMsgCert && !para->rgpMsgCert) || (para->cMsgCrl && !para->rgpMsgCrl)) return fail(E_INVALIDARG_);
    std::vector<BYTE> data;
    for (DWORD i = 0; i < count; i++) if (items[i]) data.insert(data.end(), items[i], items[i] + sizes[i]);
    sign_spec s;
    DWORD err = 0;
    if (para->pSigningCert) {
        s.signer = cert_x509(para->pSigningCert);
        if (!(s.key = signer_key(para->pSigningCert, &err))) return fail(err);
    }
    s.hash_oid = para->HashAlgorithm.pszObjId;
    for (DWORD i = 0; i < para->cMsgCert; i++) s.certs.push_back(cert_x509(para->rgpMsgCert[i]));
    for (DWORD i = 0; i < para->cMsgCrl; i++) s.crls.push_back(crl_x509(para->rgpMsgCrl[i]));
    s.nauth = para->cAuthAttr; s.auth = para->rgAuthAttr; s.nunauth = para->cUnauthAttr; s.unauth = para->rgUnauthAttr;
    std::vector<BYTE> der;
    bool ok = sign_pkcs7(s, data.data(), data.size(), detached, der, &err);
    if (s.key) EVP_PKEY_free(s.key);
    if (!ok) return fail(err);
    return put_bytes(der.data(), der.size(), out, len);
}
/* CryptMsgOpenToEncode: CMSG_DATA and CMSG_SIGNED (CMSG_SIGNED_ENCODE_INFO with at most one signer,
 * its key in hCryptProv: a CSP with dwKeySpec, or an NCrypt key); the content collects through
 * CryptMsgUpdate and is encoded at the final update */
struct SIGNER_ENCODE_INFO_ { DWORD cbSize; CERT_INFO *pCertInfo; ULONG_PTR hCryptProv; DWORD dwKeySpec; ALGID HashAlgorithm; void *pvHashAuxInfo; DWORD cAuthAttr; ATTR *rgAuthAttr;
                             DWORD cUnauthAttr; ATTR *rgUnauthAttr; };
struct SIGNED_ENCODE_INFO_ { DWORD cbSize, cSigners; SIGNER_ENCODE_INFO_ *rgSigners; DWORD cCertEncoded; BLOB *rgCertEncoded; DWORD cCrlEncoded; BLOB *rgCrlEncoded; };
namespace {
struct encode_msg {
    DWORD type = 0; bool detached = false, done = false; std::vector<BYTE> data, out;
    std::vector<X509 *> certs; std::vector<X509_CRL *> crls;
    X509 *signer = nullptr; EVP_PKEY *key = nullptr; std::string hash;
    std::vector<ATTR> auth, unauth; std::vector<std::vector<BYTE>> keep; std::vector<std::vector<BLOB>> values;   /* the attributes' copies */
};
}
static void encode_free(encode_msg *e)
{
    for (X509 *x : e->certs) X509_free(x);
    for (X509_CRL *c : e->crls) X509_CRL_free(c);
    if (e->signer) X509_free(e->signer);
    if (e->key) EVP_PKEY_free(e->key);
    delete e;
}
namespace {
void copy_attrs(encode_msg *e, DWORD n, const ATTR *a, std::vector<ATTR> &to)
{
    for (DWORD i = 0; i < n; i++) {
        e->keep.emplace_back(a[i].pszObjId, a[i].pszObjId + strlen(a[i].pszObjId) + 1);
        ATTR c = { (char *)e->keep.back().data(), a[i].cValue, nullptr };
        e->values.emplace_back();
        for (DWORD j = 0; j < a[i].cValue; j++) {
            e->keep.emplace_back(a[i].rgValue[j].pbData, a[i].rgValue[j].pbData + a[i].rgValue[j].cbData);
            e->values.back().push_back(BLOB{ a[i].rgValue[j].cbData, e->keep.back().data() });
        }
        c.rgValue = e->values.back().data();
        to.push_back(c);
    }
}
bool attrs_valid(DWORD n, const ATTR *a)
{
    if (n && !a) return false;
    for (DWORD i = 0; i < n; i++) if (!a[i].pszObjId || (a[i].cValue && !a[i].rgValue)) return false;
    return true;
}
}
static WINAPI void *tt_CryptMsgOpenToEncode(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, void *stream)
{
    (void)inner;
    if (!(enc & 0x10000)) return (void *)(intptr_t)fail(E_INVALIDARG_);
    if (stream) return (void *)(intptr_t)fail(E_INVALIDARG_);
    if (type != 1 /* CMSG_DATA */ && type != 2 /* CMSG_SIGNED */) return (void *)(intptr_t)fail(CRYPT_E_INVALID_MSG_TYPE_);
    encode_msg *e = new encode_msg();
    e->type = type; e->detached = flags & 4 /* CMSG_DETACHED_FLAG */;
    if (type == 2) {
        const SIGNED_ENCODE_INFO_ *si = (const SIGNED_ENCODE_INFO_ *)info;
        DWORD err = E_INVALIDARG_;
        bool ok = si && si->cbSize >= sizeof *si && si->cSigners <= 1 && (!si->cSigners || si->rgSigners) &&
                  (!si->cCertEncoded || si->rgCertEncoded) && (!si->cCrlEncoded || si->rgCrlEncoded);
        for (DWORD i = 0; ok && i < si->cCertEncoded; i++) {
            const unsigned char *p = si->rgCertEncoded[i].pbData;
            X509 *x = d2i_X509(NULL, &p, (long)si->rgCertEncoded[i].cbData);
            if (x) e->certs.push_back(x); else { ok = false; err = E_ASN1_BADTAG; }
        }
        for (DWORD i = 0; ok && i < si->cCrlEncoded; i++) {
            const unsigned char *p = si->rgCrlEncoded[i].pbData;
            X509_CRL *c = d2i_X509_CRL(NULL, &p, (long)si->rgCrlEncoded[i].cbData);
            if (c) e->crls.push_back(c); else { ok = false; err = E_ASN1_BADTAG; }
        }
        if (ok && si->cSigners) {
            const SIGNER_ENCODE_INFO_ &s = si->rgSigners[0];
            ok = s.cbSize >= sizeof s && s.pCertInfo && s.HashAlgorithm.pszObjId && attrs_valid(s.cAuthAttr, s.rgAuthAttr) && attrs_valid(s.cUnauthAttr, s.rgUnauthAttr);
            if (ok && !md_of_oid(s.HashAlgorithm.pszObjId)) { ok = false; err = NTE_BAD_ALGID_; }
            if (ok) {
                e->hash = s.HashAlgorithm.pszObjId;
                e->signer = x509_of_cert_info(s.pCertInfo);
                e->key = !s.hCryptProv ? nullptr : ncrypt_is_key(s.hCryptProv) ? ncrypt_key_pkey(s.hCryptProv) : capi_prov_key(s.hCryptProv, s.dwKeySpec ? s.dwKeySpec : 1);
                if (!e->signer) { ok = false; err = E_ASN1_BADTAG; }
                else if (!e->key) { ok = false; err = NTE_NO_KEY_; }
                else { copy_attrs(e, s.cAuthAttr, s.rgAuthAttr, e->auth); copy_attrs(e, s.cUnauthAttr, s.rgUnauthAttr, e->unauth); }
            }
        }
        if (!ok) { encode_free(e); return (void *)(intptr_t)fail(err); }
    }
    crypt_msg *m = new crypt_msg();
    m->enc = e;
    return m;
}
static BOOL encode_get_param(crypt_msg *m, DWORD type, void *buf, DWORD *len)
{
    encode_msg *e = m->enc;
    if (type == 1) { DWORD v = e->type; return put_bytes(&v, 4, buf, len); }   /* CMSG_TYPE_PARAM */
    if (!e->done) return fail(type == 2 || type == 3 ? 0x80091010 /* CRYPT_E_STREAM_MSG_NOT_READY */ : CRYPT_E_INVALID_MSG_TYPE_);
    if (type != 2 && type != 3) return fail(CRYPT_E_INVALID_MSG_TYPE_);
    if (type == 2) return put_bytes(e->out.data(), e->out.size(), buf, len);   /* CMSG_CONTENT_PARAM: the ContentInfo */
    /* CMSG_BARE_CONTENT_PARAM: the content without the ContentInfo around it */
    tlv t, oid, ex, inner; DWORD err;
    if (!der_read(e->out.data(), e->out.size(), t, &err)) return fail(err);
    der_reader r(t.v, t.len);
    if (!r.next(oid) || !r.next(ex)) return fail(r.err);
    der_reader ri(ex.v, ex.len);
    if (!ri.next(inner)) return fail(ri.err);
    return put_bytes(inner.start, inner.total, buf, len);
}
static BOOL encode_update(crypt_msg *m, const BYTE *d, DWORD n, BOOL final)
{
    encode_msg *e = m->enc;
    if (e->done) return fail(CRYPT_E_MSG_ERROR_);
    if (n && !d) return fail(E_INVALIDARG_);
    if (n) e->data.insert(e->data.end(), d, d + n);
    if (!final) return TRUE;
    if (e->type == 1) {   /* ContentInfo { data, [0] OCTET STRING } */
        std::vector<BYTE> v = der_oid("1.2.840.113549.1.7.1");
        std::vector<BYTE> os; der_put(os, 0x04, e->data);
        if (!e->detached) der_put(v, 0xA0, os);
        e->out = der_wrap(0x30, v);
    } else {
        sign_spec s;
        s.signer = e->signer; s.key = e->key; s.hash_oid = e->hash.c_str(); s.certs = e->certs; s.crls = e->crls;
        s.nauth = (DWORD)e->auth.size(); s.auth = e->auth.data(); s.nunauth = (DWORD)e->unauth.size(); s.unauth = e->unauth.data();
        DWORD err = 0;
        if (!sign_pkcs7(s, e->data.data(), e->data.size(), e->detached, e->out, &err)) return fail(err);
        /* the other parameters (signer info, certificates, CryptMsgControl) read the encoded message */
        const unsigned char *p = e->out.data();
        m->p7 = d2i_PKCS7(NULL, &p, (long)e->out.size());
        m->der = e->out;   /* CMSG_ENCODED_MESSAGE */
        if (m->p7 && e->detached) { m->detached = m->content_done = true; m->content = e->data; }
    }
    e->done = true;
    return TRUE;
}
/* CryptMsgCalculateEncodedLength: the size of the message CryptMsgOpenToEncode gives for cbData
 * bytes of content, encoded once with zero bytes. RSA signatures have a fixed size; DER-encoded
 * ECDSA signatures vary by a few bytes, so the length is an upper bound for them (as on Windows). */
static WINAPI DWORD tt_CryptMsgCalculateEncodedLength(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, DWORD n)
{
    void *h = tt_CryptMsgOpenToEncode(enc, flags & ~1u, type, info, inner, nullptr);
    if (!h) return 0;
    std::vector<BYTE> zero(n);
    DWORD len = 0;
    if (!encode_update(as_msg(h), zero.data(), n, TRUE) || !encode_get_param(as_msg(h), (flags & 1 /* CMSG_BARE_CONTENT_FLAG */) ? 3 : 2, nullptr, &len)) len = 0;
    DWORD err = len ? 0 : tt_get_last_error();
    if (len && as_msg(h)->enc->key && EVP_PKEY_get_base_id(as_msg(h)->enc->key) != EVP_PKEY_RSA) len += 8;
    tt_CryptMsgClose(h);
    if (!len) tt_set_last_error(err);
    return len;
}
/* CryptQueryObject: a file or blob holding a signed PE, a PKCS#7 message or a certificate */
static WINAPI BOOL tt_CryptQueryObject(DWORD t, const void *o, DWORD ect, DWORD eft, DWORD f, DWORD *et, DWORD *ct, DWORD *ft, void **s, void **m, const void **c)
{
    (void)eft; (void)f;
    if (s) *s = NULL;
    if (m) *m = NULL;
    if (c) *c = NULL;
    std::vector<unsigned char> data;
    if (t == 1 /* CERT_QUERY_OBJECT_FILE */) { if (!read_file_w((const WCHAR *)o, data)) { tt_set_last_error(2); return FALSE; } }
    else if (t == 2 /* CERT_QUERY_OBJECT_BLOB */ && o) { const BLOB_ *b = (const BLOB_ *)o; data.assign(b->pbData, b->pbData + b->cbData); }
    else { tt_set_last_error(E_INVALIDARG_); return FALSE; }
    auto out_msg = [&](crypt_msg *msg, DWORD type) {
        if (et) *et = 0x10001;   /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */
        if (ct) *ct = type;
        if (ft) *ft = 1;         /* CERT_QUERY_FORMAT_BINARY */
        if (s) *s = store_of_msg(msg);
        if (m) *m = msg; else tt_CryptMsgClose(msg);
        return TRUE;
    };
    size_t dir; uint32_t off, len; std::vector<unsigned char> sig;
    if ((ect & (1u << 10)) && pe_signature(data, &dir, &off, &len, &sig)) {   /* CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED */
        if (crypt_msg *msg = msg_from_der(sig.data(), sig.size())) return out_msg(msg, 10);
    }
    if (ect & (1u << 8)) if (crypt_msg *msg = msg_from_der(data.data(), data.size())) return out_msg(msg, 8);   /* PKCS7_SIGNED */
    if (ect & (1u << 1)) {   /* CERT_QUERY_CONTENT_FLAG_CERT: DER or PEM */
        std::vector<unsigned char> der = data;
        if (data.size() > 10 && !memcmp(data.data(), "-----BEGIN", 10)) {
            BIO *b = BIO_new_mem_buf(data.data(), (int)data.size());
            X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);
            BIO_free(b);
            der.clear();
            if (x) { unsigned char *d = NULL; int dl = i2d_X509(x, &d); if (dl > 0) der.assign(d, d + dl); OPENSSL_free(d); X509_free(x); }
        }
        if (const CERT_CONTEXT *x = der.empty() ? nullptr : cert_create(der.data(), der.size())) {
            if (et) *et = 1;
            if (ct) *ct = 1;    /* CERT_QUERY_CONTENT_CERT */
            if (ft) *ft = 1;
            void *st = store_new_memory();
            const CERT_CONTEXT *in = nullptr;
            typedef BOOL (WINAPI *add_t)(void *, const CERT_CONTEXT *, DWORD, const CERT_CONTEXT **);
            ((add_t)tt_builtin_lookup("crypt32", "CertAddCertificateContextToStore"))(st, x, 4, &in);
            cert_free(x);
            if (s) *s = st; else store_close(st);
            if (c) *c = in; else cert_free(in);
            return TRUE;
        }
    }
    tt_set_last_error(E_NO_MATCH);
    return FALSE;
}

/* ---- WinVerifyTrust: Authenticode of a file (path or handle), with provider data for the
 * WTHelper* functions while the state is open (WTD_STATEACTION_VERIFY ... CLOSE) ---- */
struct WINTRUST_FILE_INFO_ { DWORD cbStruct; const WCHAR *pcwszFilePath; HANDLE hFile; const GUID *pgKnownSubject; };
struct WINTRUST_DATA_ { DWORD cbStruct; void *pPolicyCallbackData, *pSIPClientData; DWORD dwUIChoice, fdwRevocationChecks, dwUnionChoice; void *pChoice;
                        DWORD dwStateAction; HANDLE hWVTStateData; WCHAR *pwszURLReference; DWORD dwProvFlags, dwUIContext; void *pSignatureSettings; };
namespace {
struct PROV_CERT { DWORD cbStruct; const CERT_CONTEXT *pCert; BOOL fCommercial, fTrustedRoot, fSelfSigned, fTestCert; DWORD dwRevokedReason, dwConfidence, dwError;
                   void *pTrustListContext; BOOL fTrustListSignerCert; void *pCtlContext; DWORD dwCtlError; BOOL fIsCyclic; void *pChainElement; };
struct PROV_SGNR { DWORD cbStruct; FT sftVerifyAsOf; DWORD csCertChain; PROV_CERT *pasCertChain; DWORD dwSignerType; void *psSigner; DWORD dwError;
                   DWORD csCounterSigners; PROV_SGNR *pasCounterSigners; const void *pChainContext; };
struct PROV_DATA { DWORD cbStruct; void *pWintrustData; BOOL fOpenedFile; HWND hWndParent; GUID *pgActionID; ULONG_PTR hProv; DWORD dwError, dwRegSecuritySettings,
                   dwRegPolicySettings; void *psPfns; DWORD cdwTrustStepErrors; DWORD *padwTrustStepErrors; DWORD chStores; void **pahStores; DWORD dwEncoding;
                   void *hMsg; DWORD csSigners; PROV_SGNR *pasSigners; DWORD csProvPrivData; void *pasProvPrivData; DWORD dwSubjectChoice; void *pPDSip;
                   char *pszUsageOID; BOOL fRecallWithState; FT sftSystemTime; char *pszCTLSignerUsageOID; DWORD dwProvFlags, dwFinalError; void *pRequestUsage;
                   DWORD dwTrustPubSettings, dwUIStateFlags; };
constexpr DWORD WVT_MAGIC = 0x54535657;
struct wvt_state {
    DWORD magic = WVT_MAGIC;
    PROV_DATA pd; PROV_SGNR sgnr; std::vector<PROV_CERT> certs; DWORD steps[38] = {};
    void *store = nullptr; crypt_msg *msg = nullptr; const void *chain = nullptr; std::vector<BYTE> signer_info; GUID action;
};
pthread_mutex_t wvt_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<wvt_state *> *wvt_states;
wvt_state *as_wvt(const void *h)
{
    tt::ScopedLock l(wvt_lock);
    if (!h || !wvt_states) return nullptr;
    for (wvt_state *s : *wvt_states) if (s == h) return s;
    return nullptr;
}
void wvt_free(wvt_state *s)
{
    { tt::ScopedLock l(wvt_lock); if (wvt_states) for (auto it = wvt_states->begin(); it != wvt_states->end(); ++it) if (*it == s) { wvt_states->erase(it); break; } }
    for (auto &c : s->certs) cert_free(c.pCert);
    if (s->chain) ((void (WINAPI *)(const void *))tt_builtin_lookup("crypt32", "CertFreeCertificateChain"))(s->chain);
    if (s->msg) { PKCS7_free(s->msg->p7); s->msg->magic = 0; delete s->msg; }
    if (s->store) store_close(s->store);
    s->magic = 0;
    delete s;
}
bool read_handle_all(HANDLE h, std::vector<unsigned char> &out)
{
    typedef DWORD (WINAPI *seek_t)(HANDLE, LONG, LONG *, DWORD);
    typedef BOOL (WINAPI *read_t)(HANDLE, void *, DWORD, DWORD *, void *);
    if (((seek_t)tt_builtin_lookup("kernel32", "SetFilePointer"))(h, 0, nullptr, 0) == 0xFFFFFFFF) return false;
    unsigned char buf[65536]; DWORD got;
    out.clear();
    while (((read_t)tt_builtin_lookup("kernel32", "ReadFile"))(h, buf, sizeof buf, &got, nullptr) && got) out.insert(out.end(), buf, buf + got);
    return true;
}
/* the provider data of a verified file: its signer, the signer's chain */
wvt_state *wvt_make(const std::vector<unsigned char> &f, void *data, const GUID *action)
{
    size_t dir; uint32_t off, len; std::vector<unsigned char> sig;
    wvt_state *s = new wvt_state();
    memset(&s->pd, 0, sizeof s->pd); memset(&s->sgnr, 0, sizeof s->sgnr);
    s->pd.cbStruct = sizeof s->pd; s->pd.pWintrustData = data; s->pd.dwEncoding = 0x10001;
    if (action) s->action = *action; else memset(&s->action, 0, sizeof s->action);
    s->pd.pgActionID = &s->action;
    s->pd.cdwTrustStepErrors = 38; s->pd.padwTrustStepErrors = s->steps;
    s->pd.dwSubjectChoice = 1;
    s->pd.sftSystemTime = ft_of(now_ft());
    if (pe_signature(f, &dir, &off, &len, &sig)) if (crypt_msg *m = msg_from_der(sig.data(), sig.size())) {
        s->msg = m;
        s->pd.hMsg = m;
        s->store = store_of_msg(m);
        s->pd.chStores = 1; s->pd.pahStores = &s->store;
        DWORD l = 0;
        if (tt_CryptMsgGetParam(m, 6 /* CMSG_SIGNER_INFO_PARAM */, 0, nullptr, &l)) {
            s->signer_info.resize(l);
            tt_CryptMsgGetParam(m, 6, 0, s->signer_info.data(), &l);
            SIGNER_INFO *si = (SIGNER_INFO *)s->signer_info.data();
            s->sgnr.cbStruct = sizeof s->sgnr; s->sgnr.psSigner = si; s->sgnr.sftVerifyAsOf = s->pd.sftSystemTime;
            CERT_INFO ci; memset(&ci, 0, sizeof ci); ci.Issuer = si->Issuer; ci.SerialNumber = si->SerialNumber;
            typedef const CERT_CONTEXT *(WINAPI *subj_t)(void *, DWORD, CERT_INFO *);
            const CERT_CONTEXT *signer = ((subj_t)tt_builtin_lookup("crypt32", "CertGetSubjectCertificateFromStore"))(s->store, 0x10001, &ci);
            if (signer) {
                typedef BOOL (WINAPI *chain_t)(void *, const CERT_CONTEXT *, const FT *, void *, const void *, DWORD, void *, const void **);
                struct { DWORD cbSize; struct { DWORD dwType; USAGE Usage; } RequestedUsage; } para; memset(&para, 0, sizeof para); para.cbSize = sizeof para;
                const void *chain = nullptr;
                if (((chain_t)tt_builtin_lookup("crypt32", "CertGetCertificateChain"))(nullptr, signer, nullptr, s->store, &para, 0, nullptr, &chain) && chain) {
                    s->chain = chain; s->sgnr.pChainContext = chain;
                    /* CERT_CHAIN_CONTEXT -> the first simple chain -> its elements */
                    struct TS { DWORD e, i; };
                    struct EL { DWORD cbSize; const CERT_CONTEXT *c; TS ts; };
                    struct SC { DWORD cbSize; TS ts; DWORD n; EL **el; };
                    struct CC { DWORD cbSize; TS ts; DWORD n; SC **sc; };
                    const CC *cc = (const CC *)chain;
                    for (DWORD i = 0; cc->n && i < cc->sc[0]->n; i++) {
                        const EL *el = cc->sc[0]->el[i];
                        PROV_CERT pc; memset(&pc, 0, sizeof pc);
                        pc.cbStruct = sizeof pc;
                        typedef const CERT_CONTEXT *(WINAPI *dup_t)(const CERT_CONTEXT *);
                        pc.pCert = ((dup_t)tt_builtin_lookup("crypt32", "CertDuplicateCertificateContext"))(el->c);
                        pc.fSelfSigned = (el->ts.i & 0x8) != 0;
                        pc.fTrustedRoot = pc.fSelfSigned && !(el->ts.e & 0x20);
                        pc.fCommercial = TRUE;
                        pc.dwConfidence = 0x30000000 | ((el->ts.e & 0x8) ? 0 : 0x10000000);
                        pc.dwError = (el->ts.e & 0x1) ? 0x800B0101 : 0;
                        pc.pChainElement = (void *)el;
                        s->certs.push_back(pc);
                    }
                }
                cert_free(signer);
            }
            s->sgnr.csCertChain = (DWORD)s->certs.size();
            s->sgnr.pasCertChain = s->certs.empty() ? nullptr : s->certs.data();
            s->pd.csSigners = 1; s->pd.pasSigners = &s->sgnr;
        }
    }
    tt::ScopedLock lk(wvt_lock);
    if (!wvt_states) wvt_states = new std::vector<wvt_state *>();
    wvt_states->push_back(s);
    return s;
}
}
static WINAPI LONG tt_WinVerifyTrust(HWND h, const GUID *action, void *data)
{
    (void)h;
    WINTRUST_DATA_ *d = (WINTRUST_DATA_ *)data;
    if (!d) return (LONG)0x80070057;
    if (d->dwStateAction == 2 /* WTD_STATEACTION_CLOSE */) {
        if (wvt_state *s = as_wvt(d->hWVTStateData)) wvt_free(s);
        d->hWVTStateData = NULL;
        return 0;
    }
    if (d->dwUnionChoice != 1 /* WTD_CHOICE_FILE */ || !d->pChoice) return (LONG)0x800B0100;   /* catalogs, blobs: not here */
    WINTRUST_FILE_INFO_ *fi = (WINTRUST_FILE_INFO_ *)d->pChoice;
    std::vector<unsigned char> f;
    bool ok = fi->hFile && fi->hFile != (HANDLE)(intptr_t)-1 ? read_handle_all(fi->hFile, f) : fi->pcwszFilePath && read_file_w(fi->pcwszFilePath, f);
    if (!ok) return (LONG)0x800B0003;   /* TRUST_E_SUBJECT_FORM_UNKNOWN */
    long r = verify_pe(f, fi->pcwszFilePath ? wstr8(fi->pcwszFilePath) : std::string("(handle)"));
    if (d->dwStateAction == 1 /* WTD_STATEACTION_VERIFY */) {
        wvt_state *s = wvt_make(f, d, action);
        s->pd.dwFinalError = (DWORD)r;
        d->hWVTStateData = s;
    }
    return r;
}
static WINAPI LONG tt_WinVerifyTrustEx(HWND h, const GUID *action, void *data) { return tt_WinVerifyTrust(h, action, data); }
static WINAPI void *tt_WTHelperProvDataFromStateData(HANDLE h) { wvt_state *s = as_wvt(h); return s ? &s->pd : nullptr; }
static WINAPI void *tt_WTHelperGetProvSignerFromChain(void *pd, DWORD idx, BOOL counter, DWORD cidx)
{
    PROV_DATA *p = (PROV_DATA *)pd;
    if (!p || idx >= p->csSigners) return nullptr;
    PROV_SGNR *s = &p->pasSigners[idx];
    if (counter) return cidx < s->csCounterSigners ? &s->pasCounterSigners[cidx] : nullptr;
    return s;
}
static WINAPI void *tt_WTHelperGetProvCertFromChain(void *sgnr, DWORD idx)
{
    PROV_SGNR *s = (PROV_SGNR *)sgnr;
    if (!s || idx >= s->csCertChain) return nullptr;
    return &s->pasCertChain[idx];
}

/* ---- catalogs: hashes of files; no catalog files exist here, so no catalog holds a hash ---- */
namespace {
constexpr DWORD CAT_MAGIC = 0x54414343;
struct cat_admin { DWORD magic = CAT_MAGIC; const EVP_MD *md = EVP_sha1(); };
cat_admin *as_cat(void *h) { cat_admin *c = (cat_admin *)h; return c && tt_mem_readable(c, sizeof *c) && c->magic == CAT_MAGIC ? c : nullptr; }
/* the Authenticode hash of a PE file (unsigned files too); other files: the hash of the bytes */
std::vector<unsigned char> file_hash(const std::vector<unsigned char> &f, const EVP_MD *md)
{
    std::vector<unsigned char> h;
    if (pe_image_hash(f, md, h)) return h;
    unsigned char b[EVP_MAX_MD_SIZE]; unsigned l = 0;
    if (f.size() >= 0x40 && f[0] == 'M' && f[1] == 'Z') {
        uint32_t pe = rd32(f, 0x3c);
        if ((size_t)pe + 24 + 96 + 8 * 8 <= f.size() && !memcmp(&f[pe], "PE\0\0", 4)) {
            uint16_t magic = rd16(f, pe + 24);
            size_t cks = pe + 24 + 64, dir = pe + 24 + (magic == 0x20b ? 112 : 96) + 4 * 8;
            if (dir + 8 <= f.size()) {
                EVP_MD_CTX *c = EVP_MD_CTX_new();
                EVP_DigestInit_ex(c, md, NULL);
                EVP_DigestUpdate(c, f.data(), cks);
                EVP_DigestUpdate(c, f.data() + cks + 4, dir - (cks + 4));
                EVP_DigestUpdate(c, f.data() + dir + 8, f.size() - (dir + 8));
                EVP_DigestFinal_ex(c, b, &l); EVP_MD_CTX_free(c);
                return std::vector<unsigned char>(b, b + l);
            }
        }
    }
    EVP_Digest(f.data(), f.size(), b, &l, md, NULL);
    return std::vector<unsigned char>(b, b + l);
}
BOOL calc_hash(const EVP_MD *md, HANDLE file, DWORD *len, BYTE *out, DWORD flags)
{
    if (!file || file == (HANDLE)(intptr_t)-1 || !len || flags) return fail(ERROR_INVALID_PARAMETER);
    DWORD need = (DWORD)EVP_MD_get_size(md);
    if (!out || *len < need) { *len = need; return fail(122 /* ERROR_INSUFFICIENT_BUFFER */); }
    std::vector<unsigned char> f;
    if (!read_handle_all(file, f)) return fail(ERROR_INVALID_HANDLE);
    std::vector<unsigned char> h = file_hash(f, md);
    memcpy(out, h.data(), need); *len = need;
    return TRUE;
}
}
static WINAPI BOOL tt_CryptCATAdminAcquireContext(void **out, const GUID *subsystem, DWORD flags)
{
    (void)subsystem;
    if (!out) return fail(ERROR_INVALID_PARAMETER);
    if (flags) return fail(NTE_BAD_FLAGS_);
    *out = new cat_admin();
    return TRUE;
}
static WINAPI BOOL tt_CryptCATAdminAcquireContext2(void **out, const GUID *subsystem, const WCHAR *alg, const void *policy, DWORD flags)
{
    (void)subsystem; (void)policy;
    if (!out) return fail(ERROR_INVALID_PARAMETER);
    if (flags) return fail(NTE_BAD_FLAGS_);
    cat_admin *c = new cat_admin();
    if (alg) {
        std::string a = w2u(alg);
        if (a == "SHA256") c->md = EVP_sha256();
        else if (a != "SHA1") { delete c; return fail(NTE_BAD_ALGID_); }
    }
    *out = c;
    return TRUE;
}
static WINAPI BOOL tt_CryptCATAdminReleaseContext(void *h, DWORD flags)
{
    (void)flags;
    cat_admin *c = as_cat(h);
    if (!c) return fail(ERROR_INVALID_PARAMETER);
    c->magic = 0; delete c;
    return TRUE;
}
static WINAPI BOOL tt_CryptCATAdminCalcHashFromFileHandle(HANDLE file, DWORD *len, BYTE *out, DWORD flags) { return calc_hash(EVP_sha1(), file, len, out, flags); }
static WINAPI BOOL tt_CryptCATAdminCalcHashFromFileHandle2(void *h, HANDLE file, DWORD *len, BYTE *out, DWORD flags)
{
    cat_admin *c = as_cat(h);
    if (!c) return fail(ERROR_INVALID_PARAMETER);
    return calc_hash(c->md, file, len, out, flags);
}
static WINAPI void *tt_CryptCATAdminEnumCatalogFromHash(void *h, BYTE *hash, DWORD len, DWORD flags, void **prev)
{
    (void)flags; (void)prev;
    if (!as_cat(h) || !hash || !len) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return nullptr;
}
static WINAPI BOOL tt_CryptCATAdminReleaseCatalogContext(void *h, void *ctx, DWORD flags)
{
    (void)flags;
    if (!as_cat(h) || !ctx) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}
static WINAPI BOOL tt_CryptCATCatalogInfoFromContext(void *ctx, void *info, DWORD flags)
{
    (void)flags; (void)info;
    (void)ctx;
    return fail(ERROR_INVALID_PARAMETER);   /* no catalog context can exist */
}


TT_EXPORTS("crypt32", crypt32_msg,
    TT_X(CryptBinaryToStringA), TT_X(CryptBinaryToStringW), TT_X(CryptStringToBinaryA), TT_X(CryptStringToBinaryW),
    TT_X(CryptProtectData), TT_X(CryptUnprotectData), TT_X(CryptProtectMemory), TT_X(CryptUnprotectMemory),
    TT_X(CryptMsgGetParam), TT_X(CryptMsgClose), TT_X(CryptMsgOpenToDecode), TT_X(CryptMsgUpdate), TT_X(CryptQueryObject),
    TT_X(CryptMsgControl), TT_X(CryptVerifyMessageSignature), TT_X(CryptGetMessageCertificates), TT_X(CryptSignMessage), TT_X(CryptMsgOpenToEncode),
    TT_X(CryptMsgDuplicate), TT_X(CryptMsgGetAndVerifySigner), TT_X(CryptVerifyDetachedMessageSignature), TT_X(CryptGetMessageSignerCount),
    TT_X(CryptMsgCalculateEncodedLength))
TT_EXPORTS("wintrust", wintrust, TT_X(WinVerifyTrust), TT_X(WinVerifyTrustEx), TT_X(WTHelperProvDataFromStateData),
    TT_X(WTHelperGetProvSignerFromChain), TT_X(WTHelperGetProvCertFromChain), TT_X(CryptCATAdminAcquireContext), TT_X(CryptCATAdminAcquireContext2),
    TT_X(CryptCATAdminReleaseContext), TT_X(CryptCATAdminCalcHashFromFileHandle), TT_X(CryptCATAdminCalcHashFromFileHandle2),
    TT_X(CryptCATAdminEnumCatalogFromHash), TT_X(CryptCATAdminReleaseCatalogContext), TT_X(CryptCATCatalogInfoFromContext))
