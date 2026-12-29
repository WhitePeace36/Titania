/*
 * Hunt 37 P0 + P1 Crypto Batch regression tests:
 *   - H37-CS-01 [P0] (src/crypt_message.cpp):
 *       Eliminate post-writeback guest *signer/*xchg TOCTOU arbitrary cert_free() UAF
 *       in CryptVerifyMessageSignature, CryptDecryptMessage, and
 *       CryptDecryptAndVerifyMessageSignature, plus fault-safe *dlen=0 poke after AppCall.
 *   - H37-CS-06 [P1] (src/crypt_cmsg_encode.cpp, src/crypt_cmsg_param.cpp):
 *       Do not over-read past SIGNER_V1_SIZE (V1 CMSG_SIGNER_ENCODE_INFO) at a page boundary
 *       in make_signer, CryptMsgOpenToEncode, CMSG_CTRL_ADD_SIGNER, and CryptMsgCountersign*.
 *   - H37-UNIFY-05 [P1] (src/cryptxml.cpp):
 *       Hardened alloc_handle_locked (collision probing, 32-bit wraparound safety, OOM probe).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define CMSG_SIGNER_ENCODE_INFO_HAS_CMS_FIELDS
#include <windows.h>
#include <wincrypt.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- H37-CS-01 callback harness ---- */
typedef struct {
    PCCERT_CONTEXT cert;
    PCCERT_CONTEXT *poison_slot;
    void *protect_page;
    int return_null;
} cb_ctx_t;

static PCCERT_CONTEXT WINAPI hostile_get_signer_cb(
    void *pvGetArg, DWORD dwCertEncodingType, PCERT_INFO pSignerId, HCERTSTORE hMsgCertStore)
{
    cb_ctx_t *ctx = (cb_ctx_t *)pvGetArg;
    DWORD old_prot = 0;
    (void)dwCertEncodingType;
    (void)pSignerId;
    (void)hMsgCertStore;
    if (ctx->poison_slot)
        *ctx->poison_slot = (PCCERT_CONTEXT)(uintptr_t)0xdeadbeefu;
    if (ctx->protect_page)
        VirtualProtect(ctx->protect_page, 4096, PAGE_NOACCESS, &old_prot);
    if (ctx->return_null)
        return NULL;
    return CertDuplicateCertificateContext(ctx->cert);
}

static void test_h37_cs_01(PCCERT_CONTEXT cert, HCERTSTORE store)
{
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    const BYTE plain[] = "hunt37-p0-crypt-msg-payload";
    const DWORD plain_len = (DWORD)(sizeof(plain) - 1);
    const BYTE *items[1] = { plain };
    DWORD sizes[1] = { plain_len };
    DWORD old_prot = 0;

    /* Produce a signed message and a signed+encrypted message and an encrypted message */
    CRYPT_SIGN_MESSAGE_PARA sp;
    memset(&sp, 0, sizeof(sp));
    sp.cbSize = sizeof(sp);
    sp.dwMsgEncodingType = ENC;
    sp.pSigningCert = cert;
    sp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    sp.cMsgCert = 1;
    sp.rgpMsgCert = &cert;

    BYTE signed_blob[8192];
    DWORD signed_len = sizeof(signed_blob);
    CHECK(CryptSignMessage(&sp, FALSE, 1, items, sizes, signed_blob, &signed_len),
          "CryptSignMessage err=%#lx", (unsigned long)GetLastError());

    CRYPT_ENCRYPT_MESSAGE_PARA ep;
    memset(&ep, 0, sizeof(ep));
    ep.cbSize = sizeof(ep);
    ep.dwMsgEncodingType = ENC;
    ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;

    BYTE enc_blob[8192];
    DWORD enc_len = sizeof(enc_blob);
    CHECK(CryptEncryptMessage(&ep, 1, &cert, plain, plain_len, enc_blob, &enc_len),
          "CryptEncryptMessage err=%#lx", (unsigned long)GetLastError());

    BYTE sign_enc_blob[12288];
    DWORD sign_enc_len = sizeof(sign_enc_blob);
    CHECK(CryptSignAndEncryptMessage(&sp, &ep, 1, &cert, plain, plain_len, sign_enc_blob, &sign_enc_len),
          "CryptSignAndEncryptMessage err=%#lx", (unsigned long)GetLastError());

    /* Dedicated pages we can toggle between PAGE_READWRITE and PAGE_NOACCESS */
    BYTE *pg_dlen = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *pg_signer = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *pg_xchg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *pg_noaccess = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(pg_dlen && pg_signer && pg_xchg && pg_noaccess, "VirtualAlloc failed");
    if (!pg_dlen || !pg_signer || !pg_xchg || !pg_noaccess) return;

    /* 1a-i: CryptVerifyMessageSignature with dlen=NULL while callback poisons *signer */
    {
        PCCERT_CONTEXT *signer_slot = (PCCERT_CONTEXT *)pg_signer;
        *signer_slot = NULL;
        cb_ctx_t ctx = { cert, signer_slot, NULL, 0 };
        CRYPT_VERIFY_MESSAGE_PARA vp;
        memset(&vp, 0, sizeof(vp));
        vp.cbSize = sizeof(vp);
        vp.dwMsgAndCertEncodingType = ENC;
        vp.pfnGetSignerCertificate = hostile_get_signer_cb;
        vp.pvGetArg = &ctx;
        SetLastError(0);
        BOOL ok = CryptVerifyMessageSignature(&vp, 0, signed_blob, signed_len, NULL, NULL, signer_slot);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "verify dlen=NULL poison: ok=%d err=%#lx", ok, (unsigned long)GetLastError());
    }

    /* 1a-ii: CryptVerifyMessageSignature with ERROR_MORE_DATA while callback poisons *signer */
    {
        PCCERT_CONTEXT *signer_slot = (PCCERT_CONTEXT *)pg_signer;
        *signer_slot = NULL;
        BYTE small_buf[4];
        DWORD small_len = sizeof(small_buf);
        cb_ctx_t ctx = { cert, signer_slot, NULL, 0 };
        CRYPT_VERIFY_MESSAGE_PARA vp;
        memset(&vp, 0, sizeof(vp));
        vp.cbSize = sizeof(vp);
        vp.dwMsgAndCertEncodingType = ENC;
        vp.pfnGetSignerCertificate = hostile_get_signer_cb;
        vp.pvGetArg = &ctx;
        SetLastError(0);
        BOOL ok = CryptVerifyMessageSignature(&vp, 0, signed_blob, signed_len, small_buf, &small_len, signer_slot);
        CHECK(!ok && GetLastError() == ERROR_MORE_DATA && small_len == plain_len,
              "verify MORE_DATA poison: ok=%d err=%#lx len=%lu", ok, (unsigned long)GetLastError(), (unsigned long)small_len);
    }

    /* 1a-iii: CryptVerifyMessageSignature callback unmaps dlen and returns NULL -> fault-safe *dlen=0 poke */
    {
        DWORD *dlen_slot = (DWORD *)pg_dlen;
        *dlen_slot = 64;
        cb_ctx_t ctx = { cert, NULL, pg_dlen, 1 };
        CRYPT_VERIFY_MESSAGE_PARA vp;
        memset(&vp, 0, sizeof(vp));
        vp.cbSize = sizeof(vp);
        vp.dwMsgAndCertEncodingType = ENC;
        vp.pfnGetSignerCertificate = hostile_get_signer_cb;
        vp.pvGetArg = &ctx;
        BYTE out[64];
        SetLastError(0);
        BOOL ok = CryptVerifyMessageSignature(&vp, 0, signed_blob, signed_len, out, dlen_slot, NULL);
        CHECK(!ok && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND,
              "verify unmapped dlen after AppCall: ok=%d err=%#lx", ok, (unsigned long)GetLastError());
        VirtualProtect(pg_dlen, 4096, PAGE_READWRITE, &old_prot);
    }

    /* 1a-iv: CryptVerifyMessageSignature callback unmaps signer -> fails with E_ACCESS_VIOLATION and zeroes *dlen */
    {
        PCCERT_CONTEXT *signer_slot = (PCCERT_CONTEXT *)pg_signer;
        *signer_slot = NULL;
        DWORD *dlen_slot = (DWORD *)pg_dlen;
        *dlen_slot = 64;
        cb_ctx_t ctx = { cert, NULL, pg_signer, 0 };
        CRYPT_VERIFY_MESSAGE_PARA vp;
        memset(&vp, 0, sizeof(vp));
        vp.cbSize = sizeof(vp);
        vp.dwMsgAndCertEncodingType = ENC;
        vp.pfnGetSignerCertificate = hostile_get_signer_cb;
        vp.pvGetArg = &ctx;
        BYTE out[64];
        SetLastError(0);
        BOOL ok = CryptVerifyMessageSignature(&vp, 0, signed_blob, signed_len, out, dlen_slot, signer_slot);
        CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION && *dlen_slot == 0,
              "verify unmapped signer after AppCall: ok=%d err=%#lx dlen=%lu",
              ok, (unsigned long)GetLastError(), (unsigned long)*dlen_slot);
        VirtualProtect(pg_signer, 4096, PAGE_READWRITE, &old_prot);
    }

    /* 1b: CryptDecryptMessage MORE_DATA, unmapped out, len=NULL, and success */
    {
        CRYPT_DECRYPT_MESSAGE_PARA dp;
        memset(&dp, 0, sizeof(dp));
        dp.cbSize = sizeof(dp);
        dp.dwMsgAndCertEncodingType = ENC;
        dp.cCertStore = 1;
        dp.rghCertStore = &store;

        PCCERT_CONTEXT xchg = (PCCERT_CONTEXT)(uintptr_t)0x1234u;
        BYTE tiny[4];
        DWORD tlen = sizeof(tiny);
        SetLastError(0);
        BOOL ok = CryptDecryptMessage(&dp, enc_blob, enc_len, tiny, &tlen, &xchg);
        CHECK(!ok && GetLastError() == ERROR_MORE_DATA && tlen == plain_len && xchg == NULL,
              "decrypt MORE_DATA: ok=%d err=%#lx len=%lu xchg=%p",
              ok, (unsigned long)GetLastError(), (unsigned long)tlen, (void *)xchg);

        xchg = (PCCERT_CONTEXT)(uintptr_t)0x1234u;
        tlen = 64;
        SetLastError(0);
        ok = CryptDecryptMessage(&dp, enc_blob, enc_len, pg_noaccess, &tlen, &xchg);
        CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION && xchg == NULL,
              "decrypt noaccess out: ok=%d err=%#lx xchg=%p",
              ok, (unsigned long)GetLastError(), (void *)xchg);

        xchg = NULL;
        ok = CryptDecryptMessage(&dp, enc_blob, enc_len, NULL, NULL, &xchg);
        CHECK(ok && xchg != NULL, "decrypt len=NULL: ok=%d err=%#lx xchg=%p",
              ok, (unsigned long)GetLastError(), (void *)xchg);
        if (xchg) CertFreeCertificateContext(xchg);

        BYTE dec_out[64];
        DWORD dec_len = sizeof(dec_out);
        xchg = NULL;
        ok = CryptDecryptMessage(&dp, enc_blob, enc_len, dec_out, &dec_len, &xchg);
        CHECK(ok && dec_len == plain_len && memcmp(dec_out, plain, plain_len) == 0 && xchg != NULL,
              "decrypt ok: ok=%d len=%lu xchg=%p", ok, (unsigned long)dec_len, (void *)xchg);
        if (xchg) CertFreeCertificateContext(xchg);
    }

    /* 1c-i: CryptDecryptAndVerifyMessageSignature callback poisons *signer AND unmaps xchg */
    {
        CRYPT_DECRYPT_MESSAGE_PARA dp;
        memset(&dp, 0, sizeof(dp));
        dp.cbSize = sizeof(dp);
        dp.dwMsgAndCertEncodingType = ENC;
        dp.cCertStore = 1;
        dp.rghCertStore = &store;

        PCCERT_CONTEXT *signer_slot = (PCCERT_CONTEXT *)pg_signer;
        PCCERT_CONTEXT *xchg_slot = (PCCERT_CONTEXT *)pg_xchg;
        *signer_slot = NULL;
        *xchg_slot = NULL;
        cb_ctx_t ctx = { cert, signer_slot, pg_xchg, 0 };
        CRYPT_VERIFY_MESSAGE_PARA vp;
        memset(&vp, 0, sizeof(vp));
        vp.cbSize = sizeof(vp);
        vp.dwMsgAndCertEncodingType = ENC;
        vp.pfnGetSignerCertificate = hostile_get_signer_cb;
        vp.pvGetArg = &ctx;

        BYTE out[64];
        DWORD out_len = sizeof(out);
        SetLastError(0);
        BOOL ok = CryptDecryptAndVerifyMessageSignature(
            &dp, &vp, 0, sign_enc_blob, sign_enc_len, out, &out_len, xchg_slot, signer_slot);
        CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
              "decrypt+verify unmapped xchg + poisoned signer: ok=%d err=%#lx",
              ok, (unsigned long)GetLastError());
        VirtualProtect(pg_xchg, 4096, PAGE_READWRITE, &old_prot);
    }

    /* 1c-ii: CryptDecryptAndVerifyMessageSignature callback unmaps signer while xchg is writable */
    {
        CRYPT_DECRYPT_MESSAGE_PARA dp;
        memset(&dp, 0, sizeof(dp));
        dp.cbSize = sizeof(dp);
        dp.dwMsgAndCertEncodingType = ENC;
        dp.cCertStore = 1;
        dp.rghCertStore = &store;

        PCCERT_CONTEXT *signer_slot = (PCCERT_CONTEXT *)pg_signer;
        PCCERT_CONTEXT *xchg_slot = (PCCERT_CONTEXT *)pg_xchg;
        *signer_slot = NULL;
        *xchg_slot = NULL;
        cb_ctx_t ctx = { cert, NULL, pg_signer, 0 };
        CRYPT_VERIFY_MESSAGE_PARA vp;
        memset(&vp, 0, sizeof(vp));
        vp.cbSize = sizeof(vp);
        vp.dwMsgAndCertEncodingType = ENC;
        vp.pfnGetSignerCertificate = hostile_get_signer_cb;
        vp.pvGetArg = &ctx;

        BYTE out[64];
        DWORD out_len = sizeof(out);
        SetLastError(0);
        BOOL ok = CryptDecryptAndVerifyMessageSignature(
            &dp, &vp, 0, sign_enc_blob, sign_enc_len, out, &out_len, xchg_slot, signer_slot);
        CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION && *xchg_slot == NULL,
              "decrypt+verify unmapped signer: ok=%d err=%#lx xchg=%p",
              ok, (unsigned long)GetLastError(), (void *)*xchg_slot);
        VirtualProtect(pg_signer, 4096, PAGE_READWRITE, &old_prot);
    }

    /* 1c-iii: CryptDecryptAndVerifyMessageSignature normal success */
    {
        CRYPT_DECRYPT_MESSAGE_PARA dp;
        memset(&dp, 0, sizeof(dp));
        dp.cbSize = sizeof(dp);
        dp.dwMsgAndCertEncodingType = ENC;
        dp.cCertStore = 1;
        dp.rghCertStore = &store;

        CRYPT_VERIFY_MESSAGE_PARA vp;
        memset(&vp, 0, sizeof(vp));
        vp.cbSize = sizeof(vp);
        vp.dwMsgAndCertEncodingType = ENC;

        BYTE out[64];
        DWORD out_len = sizeof(out);
        PCCERT_CONTEXT xchg = NULL, signer = NULL;
        BOOL ok = CryptDecryptAndVerifyMessageSignature(
            &dp, &vp, 0, sign_enc_blob, sign_enc_len, out, &out_len, &xchg, &signer);
        CHECK(ok && out_len == plain_len && memcmp(out, plain, plain_len) == 0 && xchg && signer,
              "decrypt+verify ok: ok=%d err=%#lx len=%lu", ok, (unsigned long)GetLastError(), (unsigned long)out_len);
        if (xchg) CertFreeCertificateContext(xchg);
        if (signer) CertFreeCertificateContext(signer);
    }

    VirtualFree(pg_dlen, 0, MEM_RELEASE);
    VirtualFree(pg_signer, 0, MEM_RELEASE);
    VirtualFree(pg_xchg, 0, MEM_RELEASE);
    VirtualFree(pg_noaccess, 0, MEM_RELEASE);
}

/* ---- H37-CS-06 V1 CMSG_SIGNER_ENCODE_INFO at guard-page boundary ---- */
static void fill_v1_signer(BYTE *dst, size_t v1_sz, PCCERT_CONTEXT cert, HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh, DWORD spec, const char *hash_oid)
{
    CMSG_SIGNER_ENCODE_INFO tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.cbSize = (DWORD)v1_sz;
    tmp.pCertInfo = cert->pCertInfo;
    tmp.hCryptProv = kh;
    tmp.dwKeySpec = spec;
    tmp.HashAlgorithm.pszObjId = (LPSTR)hash_oid;
    memcpy(dst, &tmp, v1_sz);
}

static void test_h37_cs_06(PCCERT_CONTEXT cert)
{
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    const size_t V1_SZ = offsetof(CMSG_SIGNER_ENCODE_INFO, SignerId);
    const size_t V2_SZ = sizeof(CMSG_SIGNER_ENCODE_INFO);
    CHECK(V1_SZ < V2_SZ, "expected V1_SZ (%u) < V2_SZ (%u)", (unsigned)V1_SZ, (unsigned)V2_SZ);

    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh = 0;
    DWORD spec = 0;
    BOOL free_kh = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(cert, 0, NULL, &kh, &spec, &free_kh),
          "CryptAcquireCertificatePrivateKey err=%#lx", (unsigned long)GetLastError());
    if (!kh) return;

    /* Two-page buffer: page 0 is RW, page 1 is PAGE_NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 8192 failed");
    if (!pages) { if (free_kh) CryptReleaseContext(kh, 0); return; }
    DWORD old_prot = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old_prot), "VirtualProtect guard failed");

    /* 1. Single V1 signer right against guard page -> CryptMsgOpenToEncode */
    BYTE *v1_end = pages + 4096 - V1_SZ;
    fill_v1_signer(v1_end, V1_SZ, cert, kh, spec, szOID_NIST_sha256);

    CERT_BLOB cb = { cert->cbCertEncoded, cert->pbCertEncoded };
    CMSG_SIGNED_ENCODE_INFO sei;
    memset(&sei, 0, sizeof(sei));
    sei.cbSize = sizeof(sei);
    sei.cSigners = 1;
    sei.rgSigners = (PCMSG_SIGNER_ENCODE_INFO)v1_end;
    sei.cCertEncoded = 1;
    sei.rgCertEncoded = &cb;

    HCRYPTMSG h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
    CHECK(h != NULL, "OpenToEncode 1x V1 at page edge failed err=%#lx", (unsigned long)GetLastError());
    BYTE msg[8192];
    DWORD mlen = sizeof(msg);
    if (h) {
        CHECK(CryptMsgUpdate(h, (const BYTE *)"edge-v1", 7, TRUE), "CryptMsgUpdate failed");
        CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &mlen), "CryptMsgGetParam failed");
        CryptMsgClose(h);
    }

    /* 2. CMSG_CTRL_ADD_SIGNER with V1 struct right against guard page */
    if (h) {
        HCRYPTMSG dh = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
        CHECK(dh && CryptMsgUpdate(dh, msg, mlen, TRUE), "OpenToDecode/Update failed");
        if (dh) {
            fill_v1_signer(v1_end, V1_SZ, cert, kh, spec, szOID_OIWSEC_sha1);
            CHECK(CryptMsgControl(dh, 0, CMSG_CTRL_ADD_SIGNER, v1_end),
                  "CMSG_CTRL_ADD_SIGNER V1 at page edge failed err=%#lx", (unsigned long)GetLastError());
            DWORD sc = 0, scl = sizeof(sc);
            CHECK(CryptMsgGetParam(dh, CMSG_SIGNER_COUNT_PARAM, 0, &sc, &scl) && sc == 2,
                  "expected 2 signers after ADD_SIGNER, got %lu", (unsigned long)sc);

            /* 3. CryptMsgCountersign with V1 struct right against guard page */
            fill_v1_signer(v1_end, V1_SZ, cert, kh, spec, szOID_NIST_sha256);
            CHECK(CryptMsgCountersign(dh, 0, 1, (PCMSG_SIGNER_ENCODE_INFO)v1_end),
                  "CryptMsgCountersign 1x V1 at page edge failed err=%#lx", (unsigned long)GetLastError());

            /* 4. CryptMsgCountersignEncoded with 1x V1 right against guard page */
            BYTE enc_signer[4096];
            DWORD es_len = sizeof(enc_signer);
            CHECK(CryptMsgGetParam(dh, CMSG_ENCODED_SIGNER, 0, enc_signer, &es_len),
                  "CMSG_ENCODED_SIGNER failed");
            BYTE cs_out[4096];
            DWORD cs_len = sizeof(cs_out);
            CHECK(CryptMsgCountersignEncoded(ENC, enc_signer, es_len, 1,
                                             (PCMSG_SIGNER_ENCODE_INFO)v1_end, cs_out, &cs_len),
                  "CryptMsgCountersignEncoded 1x V1 at page edge failed err=%#lx", (unsigned long)GetLastError());
            CHECK(CryptMsgVerifyCountersignatureEncoded(0, ENC, enc_signer, es_len, cs_out, cs_len, cert->pCertInfo),
                  "CryptMsgVerifyCountersignatureEncoded failed err=%#lx", (unsigned long)GetLastError());

            /* 5. Two contiguous V1 signers right against guard page -> CountersignEncoded */
            BYTE *v1_two = pages + 4096 - 2 * V1_SZ;
            fill_v1_signer(v1_two, V1_SZ, cert, kh, spec, szOID_NIST_sha256);
            fill_v1_signer(v1_two + V1_SZ, V1_SZ, cert, kh, spec, szOID_OIWSEC_sha1);
            cs_len = sizeof(cs_out);
            CHECK(CryptMsgCountersignEncoded(ENC, enc_signer, es_len, 2,
                                             (PCMSG_SIGNER_ENCODE_INFO)v1_two, cs_out, &cs_len),
                  "CryptMsgCountersignEncoded 2x V1 at page edge failed err=%#lx", (unsigned long)GetLastError());

            CryptMsgClose(dh);
        }
    }

    /* 6. Two contiguous V1 signers right against guard page -> CryptMsgOpenToEncode */
    {
        BYTE *v1_two = pages + 4096 - 2 * V1_SZ;
        fill_v1_signer(v1_two, V1_SZ, cert, kh, spec, szOID_NIST_sha256);
        fill_v1_signer(v1_two + V1_SZ, V1_SZ, cert, kh, spec, szOID_OIWSEC_sha1);
        sei.cSigners = 2;
        sei.rgSigners = (PCMSG_SIGNER_ENCODE_INFO)v1_two;
        HCRYPTMSG h2 = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
        CHECK(h2 != NULL, "OpenToEncode 2x V1 at page edge failed err=%#lx", (unsigned long)GetLastError());
        if (h2) {
            BYTE msg2[8192];
            DWORD mlen2 = sizeof(msg2);
            CHECK(CryptMsgUpdate(h2, (const BYTE *)"two-v1", 6, TRUE) &&
                  CryptMsgGetParam(h2, CMSG_CONTENT_PARAM, 0, msg2, &mlen2),
                  "2x V1 sign failed");
            CryptMsgClose(h2);
            HCRYPTMSG dh2 = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
            DWORD sc = 0, scl = sizeof(sc);
            CHECK(dh2 && CryptMsgUpdate(dh2, msg2, mlen2, TRUE) &&
                  CryptMsgGetParam(dh2, CMSG_SIGNER_COUNT_PARAM, 0, &sc, &scl) && sc == 2,
                  "2x V1 decode signer count=%lu", (unsigned long)sc);
            if (dh2) CryptMsgClose(dh2);
        }
    }

    /* 7. Negative: V2 cbSize truncated at V1_SZ before guard page MUST fail E_INVALIDARG without crashing */
    {
        fill_v1_signer(v1_end, V1_SZ, cert, kh, spec, szOID_NIST_sha256);
        *(DWORD *)v1_end = (DWORD)V2_SZ;
        sei.cSigners = 1;
        sei.rgSigners = (PCMSG_SIGNER_ENCODE_INFO)v1_end;
        SetLastError(0);
        HCRYPTMSG hb = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
        CHECK(hb == NULL && GetLastError() == (DWORD)E_INVALIDARG,
              "truncated V2 expected E_INVALIDARG, h=%p err=%#lx", (void *)hb, (unsigned long)GetLastError());
        if (hb) CryptMsgClose(hb);
    }

    /* 8. Negative: bogus cbSize at page edge MUST fail E_INVALIDARG */
    {
        *(DWORD *)v1_end = 12;
        sei.cSigners = 1;
        sei.rgSigners = (PCMSG_SIGNER_ENCODE_INFO)v1_end;
        SetLastError(0);
        HCRYPTMSG hb = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
        CHECK(hb == NULL && GetLastError() == (DWORD)E_INVALIDARG,
              "bogus cbSize expected E_INVALIDARG, h=%p err=%#lx", (void *)hb, (unsigned long)GetLastError());
        if (hb) CryptMsgClose(hb);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
    if (free_kh) CryptReleaseContext(kh, 0);
}

/* ---- H37-UNIFY-05 cryptxml handle allocation & lifecycle ---- */
typedef void *HCRYPTXML_T;
typedef struct {
    ULONG cbSize;
    const WCHAR *wszAlgorithm;
    struct { ULONG cbData; BYTE *pbData; } Encoded;
} CXML_ALG_T;
typedef struct {
    ULONG dwCharset;
    ULONG cbData;
    BYTE *pbData;
} CXML_BLOB_T;
typedef struct {
    ULONG cbSize;
    HCRYPTXML_T hDocCtxt;
    const void *pTransform;
    ULONG cSignature;
    const void **rgpSignature;
} CXML_DOC_T;

typedef HRESULT (WINAPI *pfn_CryptXmlOpenToEncode)(
    const void *, DWORD, const WCHAR *, const void *, ULONG, const void *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_CryptXmlCreateReference)(
    HCRYPTXML_T, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const CXML_ALG_T *,
    ULONG, const CXML_ALG_T *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_CryptXmlOpenToDecode)(
    const void *, DWORD, const void *, ULONG, const CXML_BLOB_T *, HCRYPTXML_T *);
typedef HRESULT (WINAPI *pfn_CryptXmlGetDocContext)(HCRYPTXML_T, const CXML_DOC_T **);
typedef HRESULT (WINAPI *pfn_CryptXmlClose)(HCRYPTXML_T);

static void test_h37_unify_05(void)
{
    HMODULE hm = LoadLibraryA("cryptxml.dll");
    CHECK(hm != NULL, "LoadLibraryA(cryptxml.dll) err=%#lx", (unsigned long)GetLastError());
    if (!hm) return;

    pfn_CryptXmlOpenToEncode fn_enc = (pfn_CryptXmlOpenToEncode)GetProcAddress(hm, "CryptXmlOpenToEncode");
    pfn_CryptXmlCreateReference fn_ref = (pfn_CryptXmlCreateReference)GetProcAddress(hm, "CryptXmlCreateReference");
    pfn_CryptXmlOpenToDecode fn_dec = (pfn_CryptXmlOpenToDecode)GetProcAddress(hm, "CryptXmlOpenToDecode");
    pfn_CryptXmlGetDocContext fn_doc = (pfn_CryptXmlGetDocContext)GetProcAddress(hm, "CryptXmlGetDocContext");
    pfn_CryptXmlClose fn_close = (pfn_CryptXmlClose)GetProcAddress(hm, "CryptXmlClose");
    CHECK(fn_enc && fn_ref && fn_dec && fn_doc && fn_close, "cryptxml exports missing");
    if (!fn_enc || !fn_ref || !fn_dec || !fn_doc || !fn_close) { FreeLibrary(hm); return; }

    /* Open 64 concurrent encode contexts + references, verify all handles are non-NULL & unique */
    enum { N = 64 };
    HCRYPTXML_T sigs[N];
    HCRYPTXML_T refs[N];
    memset(sigs, 0, sizeof(sigs));
    memset(refs, 0, sizeof(refs));

    CXML_ALG_T sha256 = { sizeof(sha256), L"http://www.w3.org/2001/04/xmlenc#sha256", { 0, NULL } };
    for (int i = 0; i < N; i++) {
        HRESULT hr = fn_enc(NULL, 0, L"sig-id", NULL, 0, NULL, &sigs[i]);
        CHECK(hr == S_OK && sigs[i] != NULL && sigs[i] != INVALID_HANDLE_VALUE,
              "OpenToEncode[%d] hr=%#lx h=%p", i, (unsigned long)hr, sigs[i]);
        if (hr == S_OK) {
            hr = fn_ref(sigs[i], 0, L"ref-id", L"#obj", NULL, &sha256, 0, NULL, &refs[i]);
            CHECK(hr == S_OK && refs[i] != NULL && refs[i] != INVALID_HANDLE_VALUE && refs[i] != sigs[i],
                  "CreateReference[%d] hr=%#lx h=%p", i, (unsigned long)hr, refs[i]);
        }
    }
    for (int i = 0; i < N; i++) {
        for (int j = i + 1; j < N; j++) {
            CHECK(sigs[i] != sigs[j] && refs[i] != refs[j] && sigs[i] != refs[j],
                  "handle collision at %d/%d", i, j);
        }
    }

    /* Close even indices, keep odd indices live, open decode docs and verify no aliasing */
    for (int i = 0; i < N; i += 2) {
        if (sigs[i]) CHECK(fn_close(sigs[i]) == S_OK, "Close even[%d]", i);
        sigs[i] = NULL;
    }

    static const char sample_xml[] = "<Root><Item>hello</Item></Root>";
    CXML_BLOB_T blob = { 1 /* UTF8 */, (ULONG)(sizeof(sample_xml) - 1), (BYTE *)sample_xml };
    HCRYPTXML_T docs[16];
    memset(docs, 0, sizeof(docs));
    for (int i = 0; i < 16; i++) {
        HRESULT hr = fn_dec(NULL, 0, NULL, 0, &blob, &docs[i]);
        CHECK(hr == S_OK && docs[i] != NULL, "OpenToDecode[%d] hr=%#lx", i, (unsigned long)hr);
        const CXML_DOC_T *dc = NULL;
        if (hr == S_OK) {
            CHECK(fn_doc(docs[i], &dc) == S_OK && dc && dc->hDocCtxt == docs[i],
                  "GetDocContext[%d] failed", i);
        }
        for (int j = 1; j < N; j += 2) {
            CHECK(docs[i] != sigs[j] && docs[i] != refs[j], "decode aliased live encode handle");
        }
    }
    for (int i = 0; i < 16; i++) {
        if (docs[i]) CHECK(fn_close(docs[i]) == S_OK, "Close doc[%d]", i);
    }
    for (int i = 1; i < N; i += 2) {
        if (sigs[i]) CHECK(fn_close(sigs[i]) == S_OK, "Close odd[%d]", i);
    }

    FreeLibrary(hm);
}

int main(void)
{
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    const WCHAR *cont = L"titania-test-h37-p0-crypt-msg-1440";
    CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET),
          "CryptAcquireContextW NEWKEYSET err=%#lx", (unsigned long)GetLastError());
    if (!prov) return 1;

    CHECK(CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key),
          "CryptGenKey err=%#lx", (unsigned long)GetLastError());
    if (!key) { CryptReleaseContext(prov, 0); return 1; }
    CryptDestroyKey(key);

    BYTE subj_buf[256];
    DWORD subj_len = sizeof(subj_buf);
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=TitaniaH37Crypto", CERT_X500_NAME_STR,
                         NULL, subj_buf, &subj_len, NULL),
          "CertStrToNameW err=%#lx", (unsigned long)GetLastError());
    CERT_NAME_BLOB subj = { subj_len, subj_buf };
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = (LPWSTR)cont;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate err=%#lx", (unsigned long)GetLastError());

    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(store != NULL, "CertOpenStore err=%#lx", (unsigned long)GetLastError());
    if (cert && store) {
        CHECK(CertAddCertificateContextToStore(store, cert, CERT_STORE_ADD_ALWAYS, NULL),
              "CertAddCertificateContextToStore err=%#lx", (unsigned long)GetLastError());
        test_h37_cs_01(cert, store);
        test_h37_cs_06(cert);
    }
    test_h37_unify_05();

    if (store) CertCloseStore(store, 0);
    if (cert) CertFreeCertificateContext(cert);
    CryptReleaseContext(prov, 0);
    CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);

    if (g_fails) {
        printf("TEST_H37_P0_CRYPT_MSG_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H37_P0_CRYPT_MSG_1440 OK\n");
    return 0;
}
