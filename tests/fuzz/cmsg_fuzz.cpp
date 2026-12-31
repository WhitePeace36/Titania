/*
 * libFuzzer harness for the CryptMsg decoder (src/crypt_cmsg*.cpp), built natively for x86-64 and
 * i386 with AddressSanitizer and UBSan by make fuzz (x86-64) or tests/fuzz/build_cmsg_fuzz.sh.
 *
 * The harness includes the crypt_cmsg*.cpp files (their exports are static) and links crypt_asn1.cpp; the
 * few runtime functions they need are stubbed below. The Windows TEB (last error) is a static
 * buffer behind %gs (x86-64) or %fs (i386). The leaf key of tests/crypt32_fixtures.h stands in for
 * every CSP / NCrypt key and every public key (fake_spki holds its public key), so signatures made
 * by the seed corpus verify and enveloped seeds decrypt.
 *
 * Input: byte 0 selects the mode, the rest is the message.
 *   bits 0-2  open type: 0 (from the ContentInfo), CMSG_DATA, SIGNED, ENVELOPED, HASHED (mod 5)
 *   bit 3     CMSG_DETACHED_FLAG (a short detached content follows the message)
 *   bit 4     streamed (CMSG_STREAM_INFO); bits 5-7 the split: whole, byte by byte, or pieces
 * Every input is also decoded whole with type 0; when both decodes succeed, the content they give
 * must be the same. After a decode every parameter is read (size query, exact buffer, short buffer)
 * and the controls run: verify hash / signature, decrypt and key-transport decrypt, countersignature,
 * cert / CRL / signer / attribute edits, ADD_SIGNER, ADD_CMS_SIGNER_INFO, countersigning, and a
 * re-encoded signed message must decode again. msg_decode (CryptQueryObject's path) runs too.
 *
 * Seeds: CMSG_FUZZ_SEEDS=<dir> ./cmsg_fuzz -runs=0 writes messages made by the encoder.
 */
#include "../../src/crypt_cmsg.cpp"
#include "../../src/crypt_cmsg_encode.cpp"
#include "../../src/crypt_cmsg_param.cpp"
#include "../crypt32_fixtures.h"
#include <openssl/rsa.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __x86_64__
#include <asm/prctl.h>
#include <sys/syscall.h>
#else
#include <asm/ldt.h>
#include <sys/syscall.h>
#endif

/* ---- runtime stubs ---- */
int tt_debug;
static tt_export_table *tables;
void tt_register_exports(tt_export_table *t) { t->next = tables; tables = t; }
void *tt_builtin_lookup(const char *dll, const char *fn)
{
    for (tt_export_table *t = tables; t; t = t->next)
        if (!strcmp(t->dll, dll))
            for (size_t i = 0; i < t->count; i++) if (!strcmp(t->exports[i].name, fn)) return t->exports[i].fn;
    return nullptr;
}
bool tt_mem_readable(const void *p, size_t n) { return p != nullptr; }
void tt_heap_free(void *p) { free(p); }
WINAPI void *tt_local_alloc(size_t n, bool zero) { return zero ? calloc(1, n ? n : 1) : malloc(n ? n : 1); }
void tt_log(const char *fmt, ...) { (void)fmt; }
size_t tt_wcslen(const WCHAR *w) { size_t n = 0; while (w[n]) n++; return n; }
char *tt_w2u(const WCHAR *w, int len)
{
    size_t n = len < 0 ? tt_wcslen(w) : (size_t)len;
    char *s = (char *)malloc(n * 3 + 1), *o = s;
    for (size_t i = 0; i < n; i++) { WCHAR c = w[i]; if (c < 0x80) *o++ = (char)c; else if (c < 0x800) { *o++ = (char)(0xC0 | c >> 6); *o++ = (char)(0x80 | (c & 0x3F)); }
                                     else { *o++ = (char)(0xE0 | c >> 12); *o++ = (char)(0x80 | (c >> 6 & 0x3F)); *o++ = (char)(0x80 | (c & 0x3F)); } }
    *o = 0;
    return s;
}
WCHAR *tt_u2w(const char *s, int len)
{
    size_t n = len < 0 ? strlen(s) : (size_t)len;
    WCHAR *w = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    size_t k = 0;
    for (size_t i = 0; i < n; i++) w[k++] = (BYTE)s[i];   /* ASCII is all the stubs see */
    w[k] = 0;
    return w;
}
namespace cr {
static EVP_PKEY *leaf_key;
constexpr ULONG_PTR FAKE_PROV = 0x1234;
void cert_free(const CERT_CONTEXT *) {}
void store_close(void *) {}
void *store_collection() { return nullptr; }
void store_coll_add(void *, void *) {}
bool capi_is_prov(ULONG_PTR h) { return h == FAKE_PROV; }
EVP_PKEY *capi_prov_key(ULONG_PTR h, DWORD spec, bool *) { if (h != FAKE_PROV || !spec) return nullptr; EVP_PKEY_up_ref(leaf_key); return leaf_key; }
bool ncrypt_is_key(ULONG_PTR) { return false; }
EVP_PKEY *ncrypt_key_pkey(ULONG_PTR) { return nullptr; }
EVP_CIPHER *cipher_fetch(const char *name) { return EVP_CIPHER_fetch(NULL, name, NULL); }   /* no legacy provider: RC2/RC4/DES fail */
EVP_PKEY *pkey_from_spki(const SPKI *spki) { if (!spki) return nullptr; EVP_PKEY_up_ref(leaf_key); return leaf_key; }
}

/* ---- the TEB ---- */
static __attribute__((aligned(4096))) uint8_t fake_teb[0x2000];
static void teb_setup()
{
#ifdef __x86_64__
    *(uint8_t **)(fake_teb + 0x30) = fake_teb;
    syscall(SYS_arch_prctl, ARCH_SET_GS, (unsigned long)fake_teb);
#else
    *(uint8_t **)(fake_teb + 0x18) = fake_teb;
    struct user_desc d; memset(&d, 0, sizeof d);
    d.entry_number = 0; d.base_addr = (unsigned)(uintptr_t)fake_teb; d.limit = 0xFFFFF; d.seg_32bit = 1; d.limit_in_pages = 1; d.useable = 1;
    if (syscall(SYS_modify_ldt, 1, &d, sizeof d)) { perror("modify_ldt"); abort(); }
    unsigned short sel = (unsigned short)(d.entry_number << 3 | 7);   /* LDT, ring 3 */
    __asm__ volatile("movw %0, %%fs" : : "r"(sel));
#endif
}

/* ---- helpers ---- */
static const DWORD ENC = 0x10001;
struct sink { bytes out; int finals = 0; int fail_at = 0, calls = 0; };
static WINAPI BOOL sink_out(const void *arg, BYTE *pb, DWORD cb, BOOL final)
{
    sink *s = (sink *)arg;
    if (s->fail_at && ++s->calls == s->fail_at) return FALSE;
    if (cb) s->out.insert(s->out.end(), pb, pb + cb);
    if (final) s->finals++;
    return TRUE;
}
static BYTE issuer_der[] = { 0x30, 0x10, 0x31, 0x0E, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x05, 'f', 'u', 'z', 'z', 'y' };
static BYTE serial_le[] = { 0x01, 0x10 };
static SPKI fake_spki;
static CERT_INFO fake_cert;

static void read_all_params(void *h)
{
    static const DWORD types[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39 };
    for (DWORD t : types)
        for (DWORD i = 0; i < 3; i++) {
            DWORD l = 0;
            if (!tt_CryptMsgGetParam(h, t, i, nullptr, &l)) continue;
            if (l > (64u << 20)) abort();   /* a size no message here can have */
            BYTE *b = (BYTE *)malloc(l ? l : 1);
            DWORD l2 = l;
            if (!tt_CryptMsgGetParam(h, t, i, b, &l2) || l2 > l) { free(b); continue; }
            if (l) { DWORD l3 = l - 1; tt_CryptMsgGetParam(h, t, i, b, &l3); }   /* too small: ERROR_MORE_DATA, no overrun */
            free(b);
        }
}
static BYTE mode_bits;
static void controls(void *h, const BYTE *det, size_t detn)
{
    tt_CryptMsgControl(h, 0, 5, nullptr);   /* VERIFY_HASH */
    for (DWORD i = 0; i < 2; i++) {
        VERIFY_EX_PARA_ v = { sizeof v, 0, i, 1, &fake_spki };
        tt_CryptMsgControl(h, 0, 19, &v);
    }
    tt_CryptMsgControl(h, 0, 1, &fake_cert);   /* VERIFY_SIGNATURE */
    DECRYPT_PARA_ d = { sizeof d, cr::FAKE_PROV, 1, 0 };
    tt_CryptMsgControl(h, 0, 2, &d);
    { DWORD rl = 0; if (tt_CryptMsgGetParam(h, 36, 0, nullptr, &rl) && rl < (1u << 20)) { bytes rb(rl); if (tt_CryptMsgGetParam(h, 36, 0, rb.data(), &rl)) {
        KEY_TRANS_DECRYPT_PARA_ kd = { sizeof kd, cr::FAKE_PROV, 1, ((CMS_RECIPIENT_INFO_ *)rb.data())->pKeyTrans, 0 };
        if ((mode_bits & 0x80)) tt_CryptMsgControl(h, 0, 16, &kd); } } }
    d.dwRecipientIndex = 1; tt_CryptMsgControl(h, 0, 2, &d);
    read_all_params(h);
    /* countersignatures over the encoded signer */
    DWORD l = 0;
    if (tt_CryptMsgGetParam(h, 28, 0, nullptr, &l) && l && l < (1u << 20)) {
        bytes si(l);
        if (tt_CryptMsgGetParam(h, 28, 0, si.data(), &l)) {
            tt_CryptMsgVerifyCountersignatureEncodedEx(0, ENC, si.data(), l, si.data(), l, 1, &fake_spki, 0, nullptr);
            tt_CryptMsgVerifyCountersignatureEncoded(0, ENC, si.data(), l, si.data(), l, &fake_cert);
        }
    }
    /* edits, then re-encoding */
    void *dup = tt_CryptMsgDuplicate(h);
    BLOB cert = { sizeof fx_leaf_der, (BYTE *)fx_leaf_der };
    tt_CryptMsgControl(h, 0, 10, &cert);   /* ADD_CERT */
    DWORD idx = 0;
    tt_CryptMsgControl(h, 0, 11, &idx);    /* DEL_CERT 0 */
    tt_CryptMsgControl(h, 0, 13, &idx);    /* DEL_CRL 0 */
    BYTE attr[] = { 0x30, 0x0A, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x31, 0x03, 0x04, 0x01, 0x58 };
    ADD_UNAUTH_PARA_ ua = { sizeof ua, 0, { sizeof attr, attr } };
    tt_CryptMsgControl(h, 0, 8, &ua);
    DEL_UNAUTH_PARA_ du = { sizeof du, 0, 0 };
    tt_CryptMsgControl(h, 0, 9, &du);
    SIGNER_ENCODE_INFO_ cs; memset(&cs, 0, sizeof cs);
    cs.cbSize = sizeof cs; cs.pCertInfo = &fake_cert; cs.hCryptProv = cr::FAKE_PROV; cs.dwKeySpec = 1; cs.HashAlgorithm.pszObjId = (char *)"2.16.840.1.101.3.4.2.1";
    tt_CryptMsgCountersign(h, 0, 1, &cs);
    l = 0;
    if (tt_CryptMsgGetParam(h, 29, 0, nullptr, &l) && l < (64u << 20)) { bytes b(l ? l : 1); tt_CryptMsgGetParam(h, 29, 0, b.data(), &l); }
    tt_CryptMsgControl(h, 0, 6, &cs);      /* ADD_SIGNER */
    {   /* ADD_CMS_SIGNER_INFO with the decoded signer 0 as is */
        DWORD cl = 0;
        if (tt_CryptMsgGetParam(h, 39, 0, nullptr, &cl) && cl < (1u << 20)) { bytes cb(cl); if (tt_CryptMsgGetParam(h, 39, 0, cb.data(), &cl)) tt_CryptMsgControl(h, 0, 20, cb.data()); }
    }
    { BLOB crl = { sizeof fx_inter_crl, (BYTE *)fx_inter_crl }; tt_CryptMsgControl(h, 0, 12, &crl); }
    { VERIFY_EX_PARA_ v = { sizeof v, 0, 0, 1, &fake_spki }; tt_CryptMsgControl(h, 0, 19, &v); v.dwSignerIndex = 1; tt_CryptMsgControl(h, 0, 19, &v); v.dwSignerIndex = 2; tt_CryptMsgControl(h, 0, 19, &v); }
    tt_CryptMsgControl(h, 0, 1, &fake_cert);
    l = 0;
    if (tt_CryptMsgGetParam(h, 29, 0, nullptr, &l) && l < (64u << 20)) { bytes b(l ? l : 1); if (tt_CryptMsgGetParam(h, 29, 0, b.data(), &l)) {
        /* a re-encoded message decodes again */
        void *h2 = tt_CryptMsgOpenToDecode(ENC, 0, 0, 0, nullptr, nullptr);
        if (!tt_CryptMsgUpdate(h2, b.data(), l, TRUE)) { DWORD t = 0, tl = 4; tt_CryptMsgGetParam(h, 1, 0, &t, &tl); if (t == M_SIGNED && as_msg(h)->had_ci) { fprintf(stderr, "re-encoded message does not decode: %08x\n", tt_get_last_error()); abort(); } }
        else read_all_params(h2);
        tt_CryptMsgClose(h2);
    } }
    tt_CryptMsgControl(h, 0, 7, &idx);     /* DEL_SIGNER 0 */
    read_all_params(h);
    if (det && detn) tt_CryptMsgUpdate(h, det, (DWORD)detn, TRUE);
    tt_CryptMsgClose(h);
    if (dup) { read_all_params(dup); tt_CryptMsgClose(dup); }
}
/* the content a decode gives: through the callback (streamed) or CMSG_CONTENT_PARAM */
static bool content_of(void *h, bytes &out)
{
    DWORD l = 0;
    if (!tt_CryptMsgGetParam(h, 2, 0, nullptr, &l)) return false;
    out.resize(l);
    return tt_CryptMsgGetParam(h, 2, 0, out.data(), &l) && (out.resize(l), true);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!size) return 0;
    BYTE mode = data[0]; mode_bits = mode;
    const BYTE *msg = data + 1; size_t n = size - 1;
    static const DWORD types[] = { 0, 1, 2, 3, 5 };
    DWORD type = types[(mode & 7) % 5];
    bool detached = mode & 8, streamed = mode & 16;
    unsigned split = mode >> 5;
    static const BYTE det_content[] = "detached content";

    { DWORD e = 0; void *q = cr::msg_decode(msg, n, (mode & 1) != 0, &e); if (q) { read_all_params(q); tt_CryptMsgClose(q); } }
    /* 1: whole, type from the ContentInfo */
    bytes whole_content; bool whole_ok = false, whole_has = false; DWORD whole_type = 0;
    void *h = tt_CryptMsgOpenToDecode(ENC, 0, 0, 0, nullptr, nullptr);
    if (tt_CryptMsgUpdate(h, msg, (DWORD)n, TRUE)) {
        whole_ok = true;
        DWORD l = 4; tt_CryptMsgGetParam(h, 1, 0, &whole_type, &l);
        whole_has = content_of(h, whole_content);
    }
    controls(h, nullptr, 0);

    /* 2: as the mode says */
    sink s;
    STREAM_INFO_ si = { 0, sink_out, &s };
    h = tt_CryptMsgOpenToDecode(ENC, detached ? F_DETACHED : 0, type, 0, nullptr, streamed ? &si : nullptr);
    bool ok = true;
    if (!streamed || split == 0) ok = tt_CryptMsgUpdate(h, msg, (DWORD)n, TRUE);
    else {
        uint32_t r = (uint32_t)n * 2654435761u + mode;
        size_t at = 0;
        bool decrypted = false;
        do {
            size_t k = split == 1 ? 1 : split == 2 ? 2 : split == 3 ? 3 : split == 4 ? 7 : split == 5 ? 64 : (r = r * 1103515245u + 12345u, 1 + (r >> 16) % 97);
            if (k > n - at) k = n - at;
            ok = tt_CryptMsgUpdate(h, msg + at, (DWORD)k, at + k == n);
            at += k;
            if (ok && !decrypted && type != 2) {   /* decrypt as soon as the recipients are known (streamed) */
                DECRYPT_PARA_ d = { sizeof d, cr::FAKE_PROV, 1, 0 };
                decrypted = tt_CryptMsgControl(h, 0, 2, &d) || tt_get_last_error() != E_STREAM_NOT_READY;
            }
        } while (ok && at < n);
        if (!n) ok = tt_CryptMsgUpdate(h, msg, 0, TRUE);
    }
    if (ok && streamed && !detached && type == 0 && whole_ok && whole_has && (whole_type == M_DATA || whole_type == M_SIGNED || whole_type == M_HASHED)) {
        /* the same message streamed gives the same content */
        if (s.out != whole_content || s.finals != 1) {
            fprintf(stderr, "streamed content differs: %zu bytes (%d finals) vs %zu whole\n", s.out.size(), s.finals, whole_content.size());
            abort();
        }
    }
    if (ok && !streamed && !detached && type == 0 && whole_ok) {
        bytes c; bool has = content_of(h, c);
        if (has != whole_has || c != whole_content) { fprintf(stderr, "two whole decodes differ\n"); abort(); }
    }
    if (ok && detached) { tt_CryptMsgUpdate(h, det_content, 5, FALSE); }
    controls(h, detached ? det_content + 5 : nullptr, detached ? sizeof det_content - 6 : 0);
    return 0;
}

/* ---- seeds ---- */
static int seed_no;
static const char *seed_dir;
static void seed(BYTE mode, const bytes &m)
{
    char p[512]; snprintf(p, sizeof p, "%s/seed-%03d", seed_dir, seed_no++);
    FILE *f = fopen(p, "wb");
    if (!f) return;
    fputc(mode, f); fwrite(m.data(), 1, m.size(), f); fclose(f);
}
static bytes encode(DWORD flags, DWORD type, const void *info, const char *inner, const BYTE *c, size_t cn, int stream_mode)
{
    sink s;
    STREAM_INFO_ si = { stream_mode == 1 ? (DWORD)cn : 0xFFFFFFFF, sink_out, &s };
    void *h = tt_CryptMsgOpenToEncode(ENC, flags, type, info, inner, stream_mode ? &si : nullptr);
    bytes out;
    if (!h) { fprintf(stderr, "seed: open type %u flags %x failed %08x\n", type, flags, tt_get_last_error()); return out; }
    bool ok;
    if (stream_mode) ok = tt_CryptMsgUpdate(h, c, (DWORD)(cn / 2), FALSE) && tt_CryptMsgUpdate(h, c + cn / 2, (DWORD)(cn - cn / 2), TRUE);
    else ok = tt_CryptMsgUpdate(h, c, (DWORD)cn, TRUE);
    if (ok && !stream_mode) {
        DWORD l = 0;
        if (tt_CryptMsgGetParam(h, (flags & F_BARE) ? 3 : 2, 0, nullptr, &l)) { out.resize(l); tt_CryptMsgGetParam(h, (flags & F_BARE) ? 3 : 2, 0, out.data(), &l); out.resize(l); }
    } else if (ok) out = s.out;
    if (!ok) fprintf(stderr, "seed: update type %u failed %08x\n", type, tt_get_last_error());
    tt_CryptMsgClose(h);
    return out;
}
static void make_seeds()
{
    static const BYTE content[] = "The quick brown fox jumps over the lazy dog, again and again and again.";
    const size_t cn = sizeof content - 1;
    for (int sm = 0; sm < 3; sm++) {
        BYTE mode = sm ? 16 | (BYTE)(sm << 5) : 0;
        /* data */
        seed(mode, encode(0, M_DATA, nullptr, nullptr, content, cn, sm));
        /* hashed */
        static const char *hashes[] = { "2.16.840.1.101.3.4.2.1", "1.3.14.3.2.26", "1.2.840.113549.2.5", "2.16.840.1.101.3.4.2.3" };
        for (const char *ho : hashes) {
            HASHED_ENCODE_INFO_ hi = { sizeof hi, 0, { (char *)ho, { 0, nullptr } }, nullptr };
            seed(mode, encode(0, M_HASHED, &hi, nullptr, content, cn, sm));
            seed(mode | 8, encode(F_DETACHED, M_HASHED, &hi, nullptr, content, cn, sm));
        }
        /* signed */
        BYTE av[] = { 0x04, 0x03, 'z', 'z', 'z' };
        BLOB avb = { sizeof av, av };
        ATTR at = { (char *)"1.2.3.4.5", 1, &avb };
        SIGNER_ENCODE_INFO_ se[2]; memset(se, 0, sizeof se);
        for (int i = 0; i < 2; i++) { se[i].cbSize = sizeof se[i]; se[i].pCertInfo = &fake_cert; se[i].hCryptProv = cr::FAKE_PROV; se[i].dwKeySpec = 1; }
        se[0].HashAlgorithm.pszObjId = (char *)"2.16.840.1.101.3.4.2.1"; se[1].HashAlgorithm.pszObjId = (char *)"1.3.14.3.2.26";
        se[1].cAuthAttr = 1; se[1].rgAuthAttr = &at; se[1].cUnauthAttr = 1; se[1].rgUnauthAttr = &at;
        BLOB certs[2] = { { sizeof fx_leaf_der, (BYTE *)fx_leaf_der }, { sizeof fx_inter_der, (BYTE *)fx_inter_der } };
        BLOB crl = { sizeof fx_inter_crl, (BYTE *)fx_inter_crl };
        SIGNED_ENCODE_INFO_ sei; memset(&sei, 0, sizeof sei);
        sei.cbSize = sizeof sei;
        for (DWORD ns = 0; ns <= 2; ns++) {
            sei.cSigners = ns; sei.rgSigners = se;
            sei.cCertEncoded = ns; sei.rgCertEncoded = certs; sei.cCrlEncoded = ns == 2; sei.rgCrlEncoded = &crl;
            seed(mode, encode(0, M_SIGNED, &sei, nullptr, content, cn, sm));
            seed(mode | 8, encode(F_DETACHED, M_SIGNED, &sei, nullptr, content, cn, sm));
            if (!sm) seed(2, encode(F_BARE, M_SIGNED, &sei, nullptr, content, cn, 0));
        }
        /* CMS: key identifier signer, non-data inner content */
        BYTE kid[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        se[0].SignerId.dwIdChoice = 2; se[0].SignerId.KeyId.cbData = sizeof kid; se[0].SignerId.KeyId.pbData = kid;
        sei.cSigners = 1;
        static const BYTE inner[] = { 0x30, 0x06, 0x02, 0x01, 0x05, 0x04, 0x01, 0x41 };
        seed(mode, encode(F_CMS_ENCAP, M_SIGNED, &sei, "1.2.840.113549.1.9.16.1.4", inner, sizeof inner, sm));
        seed(mode, encode(0, M_SIGNED, &sei, "1.3.6.1.4.1.311.10.1", inner, sizeof inner, sm));
        se[0].SignerId.dwIdChoice = 0;
        /* enveloped */
        static const char *ciphers[] = { "2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.42", "1.2.840.113549.3.7", "1.2.840.113549.3.2", "1.2.840.113549.3.4", "1.3.14.3.2.7" };
        CERT_INFO *rec[2] = { &fake_cert, &fake_cert };
        for (const char *co : ciphers)
            for (DWORD nr = 1; nr <= 2; nr++) {
                ENVELOPED_ENCODE_INFO_ ei; memset(&ei, 0, sizeof ei);
                ei.cbSize = sizeof ei; ei.ContentEncryptionAlgorithm.pszObjId = (char *)co; ei.cRecipients = nr; ei.rgpRecipients = rec;
                if (nr == 2) { ei.cCertEncoded = 1; ei.rgCertEncoded = certs; ei.cUnprotectedAttr = 1; ei.rgUnprotectedAttr = &at; }
                seed(mode, encode(0, M_ENVELOPED, &ei, nullptr, content, cn, sm));
            }
    }
    /* CMS recipients: RSA-OAEP with default and with SHA-256 parameters, key identifier recipients */
    {
        static BYTE oaep256[] = { 0x30,0x2F,
            0xA0,0x0F,0x30,0x0D,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,
            0xA1,0x1C,0x30,0x1A,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x08,0x30,0x0D,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00 };
        BYTE kid[] = { 9, 8, 7, 6 };
        KEY_TRANS_ENCODE_INFO_ kt[2]; memset(kt, 0, sizeof kt);
        for (int i = 0; i < 2; i++) { kt[i].cbSize = sizeof kt[i]; kt[i].RecipientPublicKey = fake_spki.PublicKey; kt[i].KeyEncryptionAlgorithm.pszObjId = (char *)OID_RSA_OAEP; }
        kt[0].RecipientId.dwIdChoice = 1; kt[0].RecipientId.IssuerSerialNumber.Issuer = fake_cert.Issuer; kt[0].RecipientId.IssuerSerialNumber.SerialNumber = fake_cert.SerialNumber;
        kt[1].RecipientId.dwIdChoice = 2; kt[1].RecipientId.KeyId.cbData = sizeof kid; kt[1].RecipientId.KeyId.pbData = kid;
        kt[1].KeyEncryptionAlgorithm.Parameters.cbData = sizeof oaep256; kt[1].KeyEncryptionAlgorithm.Parameters.pbData = oaep256;
        RECIPIENT_ENCODE_INFO_ re[2] = { { 1, &kt[0] }, { 1, &kt[1] } };
        ENVELOPED_ENCODE_INFO_ ei; memset(&ei, 0, sizeof ei);
        ei.cbSize = sizeof ei; ei.ContentEncryptionAlgorithm.pszObjId = (char *)"2.16.840.1.101.3.4.1.2"; ei.cRecipients = 2; ei.rgCmsRecipients = re;
        static const BYTE content[] = "oaep content";
        bytes env = encode(0, M_ENVELOPED, &ei, nullptr, content, sizeof content - 1, 0);
        seed(0, env); seed(0x80, env);   /* 0x80: KEY_TRANS_DECRYPT in the harness */
        /* the same with key agreement, KEK and password recipients around the key transport ones */
        tlv ci, x, ed; DWORD e;
        if (der_read(env.data(), env.size(), ci, &e)) {
            der_reader rc(ci.v, ci.len); tlv oid;
            if (rc.next(oid) && rc.next(x) && der_read(x.v, x.len, ed, &e)) {
                der_reader r(ed.v, ed.len); tlv ver, rs, eci;
                if (r.next(ver) && r.next(rs) && r.next(eci)) {
                    static const BYTE kari[] = { 0xA1, 0x32, 0x02, 0x01, 0x03,
                        0xA0, 0x11, 0xA1, 0x0F, 0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x03, 0x02, 0x00, 0x04,
                        0xA1, 0x04, 0x04, 0x02, 'u', 'k', 0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x04,
                        0x30, 0x0D, 0x30, 0x0B, 0xA0, 0x04, 0x04, 0x02, 0x01, 0x02, 0x04, 0x03, 'k', 'k', 'k' };
                    static const BYTE kekri[] = { 0xA2, 0x25, 0x02, 0x01, 0x04,
                        0x30, 0x15, 0x04, 0x02, 'k', 'i', 0x18, 0x0F, '2', '0', '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
                        0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x05, 0x04, 0x02, 'e', 'k' };
                    static const BYTE pwri[] = { 0xA3, 0x0D, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x06, 0x04, 0x01, 0x00 };
                    bytes set(kari, kari + sizeof kari);
                    set.insert(set.end(), rs.v, rs.v + rs.len);
                    set.insert(set.end(), kekri, kekri + sizeof kekri); set.insert(set.end(), pwri, pwri + sizeof pwri);
                    bytes body(ver.start, ver.start + ver.total);
                    append(body, der_wrap(0x31, set)); body.insert(body.end(), eci.start, eci.start + eci.total);
                    bytes ctn(oid.start, oid.start + oid.total);
                    append(ctn, der_wrap(0xA0, der_wrap(0x30, body)));
                    bytes mixed = der_wrap(0x30, ctn);
                    seed(0, mixed); seed(16 | 32, mixed);
                }
            }
        }
    }
    /* the regression inputs */
    static const BYTE dd_unknown[] = { 0x30,0x2C,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x05,0xA0,0x1F,0x30,0x1D,0x02,0x01,0x00,
        0x30,0x04,0x06,0x02,0x2A,0x03,0x30,0x10,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x01,0xA0,0x03,0x04,0x01,0x41,0x04,0x00 };
    seed(0, bytes(dd_unknown, dd_unknown + sizeof dd_unknown));
    seed(16 | 32, bytes(dd_unknown, dd_unknown + sizeof dd_unknown));
    fprintf(stderr, "wrote %d seeds to %s\n", seed_no, seed_dir);
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    teb_setup();
    const BYTE *p = fx_leaf_rsa;
    cr::leaf_key = d2i_PrivateKey(EVP_PKEY_RSA, nullptr, &p, sizeof fx_leaf_rsa);
    if (!cr::leaf_key) { fprintf(stderr, "no leaf key\n"); abort(); }
    fake_spki.Algorithm.pszObjId = (char *)OID_RSA;
    { static BYTE pub[1024]; BYTE *pp = pub; int pl = i2d_PublicKey(cr::leaf_key, &pp); if (pl <= 0) abort(); fake_spki.PublicKey.cbData = (DWORD)pl; fake_spki.PublicKey.pbData = pub; }
    fake_cert.SerialNumber = { sizeof serial_le, serial_le };
    fake_cert.Issuer = { sizeof issuer_der, issuer_der };
    fake_cert.SubjectPublicKeyInfo = fake_spki;
    if ((seed_dir = getenv("CMSG_FUZZ_SEEDS"))) { mkdir(seed_dir, 0755); make_seeds(); }
    return 0;
}
