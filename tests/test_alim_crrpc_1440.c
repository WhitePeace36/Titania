/*
 * Regression tests for SIB-ALIM-12, SIB-ALIM-14, and SIB-H17HR-6:
 *   - SIB-H17HR-6 (src/crypt32.cpp): CertDuplicateStore must not resurrect handles 0->1 on closed stores
 *   - SIB-ALIM-12 (src/schannel.cpp, src/crypt32.cpp, src/crypt32_ext.cpp,
 *                  src/crypt_cmsg_encode.cpp, src/crypt_keys.cpp, src/crypto.cpp):
 *     remove artificial 1-64 MiB caps (HMAC key, cert/store props, CTL, CryptMsg, PFX,
 *     Schannel DecryptMessage/MakeSignature/VerifySignature/SspiMarshalAuthIdentity)
 *   - SIB-ALIM-14 (src/cfb.cpp, src/ndr.cpp, src/ndr_call.cpp, src/ndr_ext.cpp,
 *                  src/rpc_rt.cpp, src/usrmarshal.cpp):
 *     remove artificial 4-256 MiB RPC/NDR/marshal caps and 32/64-bit CFB FAT caps
 */
#define COBJMACROS
#define SECURITY_WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <schannel.h>
#include <security.h>
#include <sspi.h>
#include <ole2.h>
#include <oleauto.h>
#include <rpc.h>
#include <rpcndr.h>
#include <setjmp.h>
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

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx { DWORD code; };

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static const DWORD SZ_65M = 65u * 1024u * 1024u;

static PCCERT_CONTEXT make_self_signed_cert(const WCHAR *cn)
{
    BYTE name_buf[256];
    DWORD name_cb = sizeof(name_buf);
    if (!CertStrToNameW(X509_ASN_ENCODING, cn, CERT_X500_NAME_STR, NULL, name_buf, &name_cb, NULL))
        return NULL;
    CERT_NAME_BLOB sub = { name_cb, name_buf };
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    return CertCreateSelfSignCertificate(0, &sub, 0, &kpi, NULL, NULL, NULL, NULL);
}

/* ================================================================== 1. SIB-H17HR-6: CertDuplicateStore */
static void test_cert_dup_store_closed(PCCERT_CONTEXT cert)
{
    /* Memory store: close while a cert context keeps refs > 0 (still in live_stores) */
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(st != NULL, "CertOpenStore(MEMORY) failed err=%lu", GetLastError());
    if (!st) return;

    /* Normal open-store duplication still works: 2 closes succeed, 3rd fails */
    HCERTSTORE dup_open = CertDuplicateStore(st);
    CHECK(dup_open == st, "CertDuplicateStore(open) returned %p", dup_open);
    CHECK(CertCloseStore(dup_open, 0), "first CertCloseStore on open dup failed");

    PCCERT_CONTEXT held = NULL;
    CHECK(CertAddCertificateContextToStore(st, cert, CERT_STORE_ADD_ALWAYS, &held),
          "CertAddCertificateContextToStore failed err=%lu", GetLastError());
    CHECK(held != NULL, "held cert context NULL");

    /* Close the last external handle: handles 1->0, refs stays 1 because of `held` */
    CHECK(CertCloseStore(st, 0), "CertCloseStore(last handle) failed err=%lu", GetLastError());

    /* Duplicate on closed store still in live_stores MUST NOT resurrect handles 0->1 */
    HCERTSTORE res = CertDuplicateStore(st);
    (void)res;
    SetLastError(0);
    BOOL second_close = CertCloseStore(st, 0);
    DWORD err = GetLastError();
    CHECK(!second_close && err == (DWORD)E_INVALIDARG,
          "SIB-H17HR-6: CertDuplicateStore resurrected closed memory store! close=%d err=0x%08lx",
          second_close, err);

    if (held) CertFreeCertificateContext(held);

    /* File store with COMMIT_ENABLE: must not resurrect or re-save after close */
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(path, L"%s\\alim_h17hr6_%lu.sst", tmpdir, GetCurrentProcessId());
    DeleteFileW(path);

    HCERTSTORE fst = CertOpenStore(CERT_STORE_PROV_FILENAME_W,
                                   X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                   CERT_STORE_CREATE_NEW_FLAG | CERT_FILE_STORE_COMMIT_ENABLE_FLAG, path);
    CHECK(fst != NULL, "CertOpenStore(FILENAME) failed err=%lu", GetLastError());
    if (fst) {
        PCCERT_CONTEXT fheld = NULL;
        CHECK(CertAddCertificateContextToStore(fst, cert, CERT_STORE_ADD_ALWAYS, &fheld),
              "add to file store failed");
        CHECK(CertCloseStore(fst, 0), "first close of file store failed");
        CHECK(DeleteFileW(path), "DeleteFileW after close failed err=%lu", GetLastError());

        /* Try to resurrect and close again */
        (void)CertDuplicateStore(fst);
        SetLastError(0);
        BOOL fclose2 = CertCloseStore(fst, 0);
        DWORD ferr = GetLastError();
        CHECK(!fclose2 && ferr == (DWORD)E_INVALIDARG,
              "SIB-H17HR-6: CertDuplicateStore resurrected closed file store! close=%d err=0x%08lx",
              fclose2, ferr);
        CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES,
              "SIB-H17HR-6: resurrected file store re-saved deleted file!");
        if (fheld) CertFreeCertificateContext(fheld);
    }
    DeleteFileW(path);
}

/* ================================================================== 2. SIB-ALIM-12: crypto.cpp HMAC key > 1 MiB */
static void test_crypto_hmac_key_over_1m(void)
{
    HCRYPTPROV prov = 0;
    CHECK(CryptAcquireContextW(&prov, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT),
          "CryptAcquireContextW failed err=%lu", GetLastError());
    if (!prov) return;

    const DWORD kl = 2u * 1024u * 1024u;
    const DWORD blob_len = 12u + kl;
    BYTE *blob = (BYTE *)VirtualAlloc(NULL, blob_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(blob != NULL, "VirtualAlloc 2M failed");
    if (blob) {
        blob[0] = PLAINTEXTKEYBLOB;
        blob[1] = CUR_BLOB_VERSION;
        blob[2] = 0; blob[3] = 0;
        ALG_ID alg = CALG_RC2;
        memcpy(blob + 4, &alg, 4);
        memcpy(blob + 8, &kl, 4);
        blob[12] = 0x5Au;
        blob[12 + kl - 1] = 0xA5u;

        HCRYPTKEY hkey = 0;
        SetLastError(0);
        BOOL ok = CryptImportKey(prov, blob, blob_len, 0, CRYPT_IPSEC_HMAC_KEY, &hkey);
        CHECK(ok && hkey != 0, "CryptImportKey(2 MiB HMAC key) failed err=%lu", GetLastError());
        if (ok && hkey) {
            HCRYPTHASH hh = 0;
            CHECK(CryptCreateHash(prov, CALG_HMAC, hkey, 0, &hh),
                  "CryptCreateHash(CALG_HMAC) failed err=%lu", GetLastError());
            if (hh) {
                HMAC_INFO hi;
                memset(&hi, 0, sizeof(hi));
                hi.HashAlgid = CALG_SHA_256;
                CHECK(CryptSetHashParam(hh, HP_HMAC_INFO, (const BYTE *)&hi, 0),
                      "CryptSetHashParam(HP_HMAC_INFO) failed err=%lu", GetLastError());
                const char *msg = "hmac-2mb-key-test";
                CHECK(CryptHashData(hh, (const BYTE *)msg, (DWORD)strlen(msg), 0),
                      "CryptHashData failed err=%lu", GetLastError());
                BYTE dig[32] = {0};
                DWORD dlen = sizeof(dig);
                CHECK(CryptGetHashParam(hh, HP_HASHVAL, dig, &dlen, 0) && dlen == 32,
                      "CryptGetHashParam failed dlen=%lu err=%lu", dlen, GetLastError());
                CryptDestroyHash(hh);
            }
            CryptDestroyKey(hkey);
        }
        VirtualFree(blob, 0, MEM_RELEASE);
    }
    /* 2b. R1 #6: CryptSetHashParam(HP_HMAC_INFO) with > 4 KiB inner/outer pad (8 KiB) */
    {
        HCRYPTKEY hk = 0;
        BYTE kblob[28];
        memset(kblob, 0, sizeof(kblob));
        kblob[0] = PLAINTEXTKEYBLOB; kblob[1] = CUR_BLOB_VERSION;
        ALG_ID alg = CALG_RC2; DWORD kl = 16;
        memcpy(kblob + 4, &alg, 4); memcpy(kblob + 8, &kl, 4);
        memset(kblob + 12, 0x3C, 16);
        if (CryptImportKey(prov, kblob, sizeof(kblob), 0, CRYPT_IPSEC_HMAC_KEY, &hk)) {
            HCRYPTHASH hh = 0;
            if (CryptCreateHash(prov, CALG_HMAC, hk, 0, &hh)) {
                BYTE pad8k[8192];
                memset(pad8k, 0x36, sizeof(pad8k));
                HMAC_INFO hi;
                memset(&hi, 0, sizeof(hi));
                hi.HashAlgid = CALG_SHA_256;
                hi.pbInnerString = pad8k;
                hi.cbInnerString = sizeof(pad8k);
                hi.pbOuterString = pad8k;
                hi.cbOuterString = sizeof(pad8k);
                SetLastError(0);
                CHECK(CryptSetHashParam(hh, HP_HMAC_INFO, (const BYTE *)&hi, 0),
                      "R1#6 CryptSetHashParam(HP_HMAC_INFO 8K) failed err=%lu", GetLastError());
                CryptDestroyHash(hh);
            }
            CryptDestroyKey(hk);
        }
    }

    /* 2c. R1 #6: CryptSetKeyIdentifierProperty / CryptGetKeyIdentifierProperty > 64 KiB (70 KiB) */
    {
        const DWORD sz70k = 70u * 1024u;
        BYTE *val70 = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sz70k);
        CHECK(val70 != NULL, "HeapAlloc 70K failed");
        if (val70) {
            memset(val70, 0xAB, sz70k);
            BYTE kid_raw[16] = { 0x14, 0x40, 0xAA, 0xBB, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
            CRYPT_HASH_BLOB kid = { sizeof(kid_raw), kid_raw };
            CRYPT_DATA_BLOB val = { sz70k, val70 };
            SetLastError(0);
            BOOL sok = CryptSetKeyIdentifierProperty(&kid, CERT_FIRST_USER_PROP_ID,
                                                     CRYPT_KEYID_MACHINE_FLAG, NULL, NULL, &val);
            CHECK(sok, "R1#6 CryptSetKeyIdentifierProperty(70K) failed err=%lu", GetLastError());
            DWORD got = 0;
            BOOL gok = CryptGetKeyIdentifierProperty(&kid, CERT_FIRST_USER_PROP_ID,
                                                     CRYPT_KEYID_MACHINE_FLAG, NULL, NULL, NULL, &got);
            CHECK(gok && got == sz70k, "R1#6 CryptGetKeyIdentifierProperty(70K) gok=%d got=%lu err=%lu",
                  gok, got, GetLastError());
            /* clean up */
            CryptSetKeyIdentifierProperty(&kid, CERT_FIRST_USER_PROP_ID,
                                          CRYPT_KEYID_MACHINE_FLAG | CRYPT_KEYID_DELETE_FLAG, NULL, NULL, NULL);
            HeapFree(GetProcessHeap(), 0, val70);
        }
    }

    CryptReleaseContext(prov, 0);
}

/* ================================================================== 3. SIB-ALIM-12: crypt32*, cmsg, pfx > 64 MiB */
static void test_crypt32_over_64m(PCCERT_CONTEXT cert)
{
    BYTE *buf65 = (BYTE *)VirtualAlloc(NULL, SZ_65M, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf65 != NULL, "VirtualAlloc 65M failed");
    if (!buf65) return;
    buf65[0] = 0x41;
    buf65[SZ_65M - 1] = 0x5A;

    /* 3a. CertSetStoreProperty > 64 MiB */
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(st != NULL, "CertOpenStore failed");
    if (st) {
        CRYPT_DATA_BLOB b65 = { SZ_65M, buf65 };
        SetLastError(0);
        BOOL sok = CertSetStoreProperty(st, CERT_FIRST_USER_PROP_ID, 0, &b65);
        CHECK(sok, "CertSetStoreProperty(65M) failed err=%lu", GetLastError());
        DWORD qlen = 0;
        CHECK(CertGetStoreProperty(st, CERT_FIRST_USER_PROP_ID, NULL, &qlen) && qlen == SZ_65M,
              "CertGetStoreProperty(65M) size=%lu err=%lu", qlen, GetLastError());
        /* clear property before next allocs to keep i386 peak RAM low */
        CertSetStoreProperty(st, CERT_FIRST_USER_PROP_ID, 0, NULL);
        CertCloseStore(st, 0);
    }

    /* 3b. CertSetCertificateContextProperty > 64 MiB */
    PCCERT_CONTEXT cdup = CertCreateCertificateContext(X509_ASN_ENCODING, cert->pbCertEncoded, cert->cbCertEncoded);
    CHECK(cdup != NULL, "CertCreateCertificateContext failed");
    if (cdup) {
        CRYPT_DATA_BLOB b65 = { SZ_65M, buf65 };
        SetLastError(0);
        BOOL cok = CertSetCertificateContextProperty(cdup, CERT_FIRST_USER_PROP_ID, 0, &b65);
        CHECK(cok, "CertSetCertificateContextProperty(65M) failed err=%lu", GetLastError());
        DWORD qlen = 0;
        CHECK(CertGetCertificateContextProperty(cdup, CERT_FIRST_USER_PROP_ID, NULL, &qlen) && qlen == SZ_65M,
              "CertGetCertificateContextProperty(65M) size=%lu err=%lu", qlen, GetLastError());
        CertFreeCertificateContext(cdup);
    }

    /* 3c. CertFindSubjectInSortedCTL & CertFindSubjectInCTL > 64 MiB & > 65536 CTL entries */
    {
        CTL_ENTRY one_entry;
        memset(&one_entry, 0, sizeof(one_entry));
        one_entry.SubjectIdentifier.cbData = SZ_65M;
        one_entry.SubjectIdentifier.pbData = buf65;

        CTL_INFO ci;
        memset(&ci, 0, sizeof(ci));
        ci.cCTLEntry = 1;
        ci.rgCTLEntry = &one_entry;

        CTL_CONTEXT ctl;
        memset(&ctl, 0, sizeof(ctl));
        ctl.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        ctl.pCtlInfo = &ci;

        CRYPT_DATA_BLOB sid = { SZ_65M, buf65 };
        SetLastError(0);
        BOOL sfound = CertFindSubjectInSortedCTL(&sid, &ctl, 0, NULL, NULL);
        CHECK(sfound, "CertFindSubjectInSortedCTL(65M) failed err=0x%08lx", GetLastError());

        CTL_ANY_SUBJECT_INFO any;
        memset(&any, 0, sizeof(any));
        any.SubjectIdentifier.cbData = SZ_65M;
        any.SubjectIdentifier.pbData = buf65;
        SetLastError(0);
        PCTL_ENTRY found = CertFindSubjectInCTL(X509_ASN_ENCODING, CTL_ANY_SUBJECT_TYPE, &any, &ctl, 0);
        CHECK(found == &one_entry, "CertFindSubjectInCTL(65M) failed ptr=%p err=0x%08lx", found, GetLastError());

        /* > 65536 entries: entry #65599 must be found (previously clamped to 65536) */
        const DWORD nent = 65600u;
        CTL_ENTRY *ents = (CTL_ENTRY *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, nent * sizeof(CTL_ENTRY));
        CHECK(ents != NULL, "HeapAlloc 65600 CTL_ENTRY failed");
        if (ents) {
            BYTE needle[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
            ents[nent - 1].SubjectIdentifier.cbData = 4;
            ents[nent - 1].SubjectIdentifier.pbData = needle;
            ci.cCTLEntry = nent;
            ci.rgCTLEntry = ents;
            any.SubjectIdentifier.cbData = 4;
            any.SubjectIdentifier.pbData = needle;
            PCTL_ENTRY found_hi = CertFindSubjectInCTL(X509_ASN_ENCODING, CTL_ANY_SUBJECT_TYPE, &any, &ctl, 0);
            CHECK(found_hi == &ents[nent - 1],
                  "CertFindSubjectInCTL(entry 65599) failed ptr=%p err=0x%08lx", found_hi, GetLastError());
            HeapFree(GetProcessHeap(), 0, ents);
        }
    }

    /* 3d. CertCreateCTLEntryFromCertificateContextProperties > 64 MiB */
    {
        CERT_CONTEXT fake_cc;
        memset(&fake_cc, 0, sizeof(fake_cc));
        fake_cc.dwCertEncodingType = X509_ASN_ENCODING;
        fake_cc.pbCertEncoded = buf65;
        fake_cc.cbCertEncoded = SZ_65M;
        BYTE ebuf[sizeof(CTL_ENTRY) + 64];
        DWORD ecb = sizeof(ebuf);
        BOOL eok = CertCreateCTLEntryFromCertificateContextProperties(&fake_cc, 0, NULL, 0, NULL, (PCTL_ENTRY)ebuf, &ecb);
        CHECK(eok, "CertCreateCTLEntryFromCertificateContextProperties(65M) failed err=%lu", GetLastError());
        if (eok) {
            PCTL_ENTRY pe = (PCTL_ENTRY)ebuf;
            int nonzero = 0;
            for (DWORD i = 0; i < pe->SubjectIdentifier.cbData; i++)
                if (pe->SubjectIdentifier.pbData[i]) nonzero = 1;
            CHECK(pe->SubjectIdentifier.cbData == 20 && nonzero,
                  "CertCreateCTLEntry(65M) hash was zero/short (cb=%lu)", pe->SubjectIdentifier.cbData);
        }
    }

    /* 3e. CryptMsgUpdate > 64 MiB (CMSG_DATA) */
    {
        HCRYPTMSG hm = CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL);
        CHECK(hm != NULL, "CryptMsgOpenToEncode failed err=%lu", GetLastError());
        if (hm) {
            SetLastError(0);
            BOOL uok = CryptMsgUpdate(hm, buf65, SZ_65M, TRUE);
            CHECK(uok, "CryptMsgUpdate(65M) failed err=%lu", GetLastError());
            CryptMsgClose(hm);
        }
    }

    /* 3f. PFXIsPFXBlob > 64 MiB: minimal valid DER PKCS#12 v3 PFX envelope */
    {
        /*
         * PFX ::= SEQUENCE {
         *   version INTEGER (3),
         *   authSafe ContentInfo ::= SEQUENCE {
         *     contentType OID 1.2.840.113549.1.7.1 (data: 06 09 2a 86 48 86 f7 0d 01 07 01),
         *     content [0] EXPLICIT OCTET STRING (len = data_len)
         *   }
         * }
         * Header size = 6 (outer seq) + 3 (ver=3) + 6 (ci seq) + 11 (oid) + 6 ([0]) + 6 (octet) = 38 bytes
         */
        const DWORD hdr_len = 38u;
        const DWORD data_len = SZ_65M - hdr_len;
        const DWORD oct_total = 6u + data_len;
        const DWORD exp_total = 6u + oct_total;
        const DWORD ci_val = 11u + exp_total;
        const DWORD ci_total = 6u + ci_val;
        const DWORD pfx_val = 3u + ci_total;

        BYTE *p = buf65;
        /* outer SEQUENCE */
        p[0] = 0x30; p[1] = 0x84;
        p[2] = (BYTE)(pfx_val >> 24); p[3] = (BYTE)(pfx_val >> 16); p[4] = (BYTE)(pfx_val >> 8); p[5] = (BYTE)pfx_val;
        p += 6;
        /* INTEGER 3 */
        p[0] = 0x02; p[1] = 0x01; p[2] = 0x03; p += 3;
        /* ContentInfo SEQUENCE */
        p[0] = 0x30; p[1] = 0x84;
        p[2] = (BYTE)(ci_val >> 24); p[3] = (BYTE)(ci_val >> 16); p[4] = (BYTE)(ci_val >> 8); p[5] = (BYTE)ci_val;
        p += 6;
        /* OID 1.2.840.113549.1.7.1 */
        static const BYTE oid_data[11] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01 };
        memcpy(p, oid_data, 11); p += 11;
        /* [0] EXPLICIT */
        p[0] = 0xA0; p[1] = 0x84;
        p[2] = (BYTE)(oct_total >> 24); p[3] = (BYTE)(oct_total >> 16); p[4] = (BYTE)(oct_total >> 8); p[5] = (BYTE)oct_total;
        p += 6;
        /* OCTET STRING */
        p[0] = 0x04; p[1] = 0x84;
        p[2] = (BYTE)(data_len >> 24); p[3] = (BYTE)(data_len >> 16); p[4] = (BYTE)(data_len >> 8); p[5] = (BYTE)data_len;
        /* payload is zeros (buf65[SZ_65M - 1] can stay 0x5A inside octet string) */

        CRYPT_DATA_BLOB pfx = { SZ_65M, buf65 };
        CHECK(PFXIsPFXBlob(&pfx), "PFXIsPFXBlob(65M valid DER) returned FALSE");
    }

    VirtualFree(buf65, 0, MEM_RELEASE);
}

/* ================================================================== 4. SIB-ALIM-12: schannel.cpp > 64 MiB & Ex2 > 1 MiB */
static void test_schannel_over_64m(PCCERT_CONTEXT cert)
{
    /* 4a. In-process TLS handshake (client + server) */
    SCHANNEL_CRED ccred_in, scred_in;
    memset(&ccred_in, 0, sizeof(ccred_in));
    ccred_in.dwVersion = SCHANNEL_CRED_VERSION;
    ccred_in.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    ccred_in.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;

    memset(&scred_in, 0, sizeof(scred_in));
    scred_in.dwVersion = SCHANNEL_CRED_VERSION;
    scred_in.cCreds = 1;
    scred_in.paCred = &cert;
    scred_in.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;

    CredHandle ccred, scred;
    SECURITY_STATUS st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND,
                                                   NULL, &ccred_in, NULL, NULL, &ccred, NULL);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandle(client) st=0x%08lx", st);
    SECURITY_STATUS sst = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND,
                                                    NULL, &scred_in, NULL, NULL, &scred, NULL);
    CHECK(sst == SEC_E_OK, "AcquireCredentialsHandle(server) st=0x%08lx", sst);
    if (st == SEC_E_OK && sst == SEC_E_OK) {
        CtxtHandle cctx, sctx;
        int has_cctx = 0, has_sctx = 0;
        ULONG cattr = 0, sattr = 0;
        DWORD creq = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                     ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
        DWORD sreq = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
                     ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;

        BYTE *c2s = NULL, *s2c = NULL;
        ULONG c2s_len = 0, s2c_len = 0;
        SECURITY_STATUS cst = SEC_I_CONTINUE_NEEDED, svst = SEC_I_CONTINUE_NEEDED;

        for (int round = 0; round < 10 && (cst != SEC_E_OK || svst != SEC_E_OK); round++) {
            if (cst == SEC_I_CONTINUE_NEEDED) {
                SecBuffer ib = { s2c_len, SECBUFFER_TOKEN, s2c };
                SecBufferDesc id = { SECBUFFER_VERSION, 1, &ib };
                SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
                SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
                cst = InitializeSecurityContextA(&ccred, has_cctx ? &cctx : NULL, (SEC_CHAR *)"localhost",
                                                 creq, 0, 0, s2c_len ? &id : NULL, 0,
                                                 has_cctx ? NULL : &cctx, &od, &cattr, NULL);
                if (cst >= 0) has_cctx = 1;
                if (s2c) { FreeContextBuffer(s2c); s2c = NULL; s2c_len = 0; }
                if (ob.cbBuffer && ob.pvBuffer) { c2s = (BYTE *)ob.pvBuffer; c2s_len = ob.cbBuffer; }
                if (cst < 0) break;
            }
            if (svst == SEC_I_CONTINUE_NEEDED && c2s_len) {
                SecBuffer ib = { c2s_len, SECBUFFER_TOKEN, c2s };
                SecBufferDesc id = { SECBUFFER_VERSION, 1, &ib };
                SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
                SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
                svst = AcceptSecurityContext(&scred, has_sctx ? &sctx : NULL, &id, sreq, 0,
                                             has_sctx ? NULL : &sctx, &od, &sattr, NULL);
                if (svst >= 0) has_sctx = 1;
                if (c2s) { FreeContextBuffer(c2s); c2s = NULL; c2s_len = 0; }
                if (ob.cbBuffer && ob.pvBuffer) { s2c = (BYTE *)ob.pvBuffer; s2c_len = ob.cbBuffer; }
                if (svst < 0) break;
            }
        }
        if (c2s) FreeContextBuffer(c2s);
        if (s2c) FreeContextBuffer(s2c);
        CHECK(cst == SEC_E_OK && svst == SEC_E_OK, "TLS loopback handshake failed cst=0x%08lx svst=0x%08lx", cst, svst);

        if (cst == SEC_E_OK && svst == SEC_E_OK) {
            BYTE *buf65 = (BYTE *)VirtualAlloc(NULL, SZ_65M, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(buf65 != NULL, "VirtualAlloc 65M for TLS failed");
            if (buf65) {
                /* DecryptMessage with 65 MiB SECBUFFER_DATA holding 1 TLS record at offset 0 */
                SecPkgContext_StreamSizes sz;
                CHECK(QueryContextAttributesA(&cctx, SECPKG_ATTR_STREAM_SIZES, &sz) == SEC_E_OK,
                      "QueryContextAttributes(STREAM_SIZES) failed");
                const char *msg = "hello-65mb-tls";
                ULONG mlen = (ULONG)strlen(msg);
                memcpy(buf65 + sz.cbHeader, msg, mlen);
                SecBuffer eb[4] = {
                    { sz.cbHeader, SECBUFFER_STREAM_HEADER, buf65 },
                    { mlen, SECBUFFER_DATA, buf65 + sz.cbHeader },
                    { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, buf65 + sz.cbHeader + mlen },
                    { 0, SECBUFFER_EMPTY, NULL }
                };
                SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
                SECURITY_STATUS est = EncryptMessage(&cctx, 0, &ed, 0);
                CHECK(est == SEC_E_OK, "EncryptMessage failed st=0x%08lx", est);
                ULONG wire_len = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;

                SecBuffer db[4] = {
                    { SZ_65M, SECBUFFER_DATA, buf65 },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL }
                };
                SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
                SECURITY_STATUS dst = DecryptMessage(&sctx, &dd, 0, NULL);
                CHECK(dst == SEC_E_OK, "DecryptMessage(65M SECBUFFER_DATA) failed st=0x%08lx", dst);
                if (dst == SEC_E_OK) {
                    CHECK(db[1].BufferType == SECBUFFER_DATA && db[1].cbBuffer == mlen &&
                          memcmp(db[1].pvBuffer, msg, mlen) == 0,
                          "DecryptMessage(65M) plaintext mismatch");
                    CHECK(db[3].BufferType == SECBUFFER_EXTRA && db[3].cbBuffer == SZ_65M - wire_len &&
                          db[3].pvBuffer == buf65 + wire_len,
                          "DecryptMessage(65M) SECBUFFER_EXTRA mismatch type=%lu cb=%lu expected=%lu",
                          db[3].BufferType, db[3].cbBuffer, SZ_65M - wire_len);
                }

                /* MakeSignature + VerifySignature with 65 MiB SECBUFFER_DATA */
                BYTE sig[64] = {0};
                SecBuffer sb[2] = {
                    { SZ_65M, SECBUFFER_DATA, buf65 },
                    { sizeof(sig), SECBUFFER_TOKEN, sig }
                };
                SecBufferDesc sd = { SECBUFFER_VERSION, 2, sb };
                SECURITY_STATUS mst = MakeSignature(&cctx, 0, &sd, 1);
                CHECK(mst == SEC_E_OK, "MakeSignature(65M) failed st=0x%08lx", mst);
                if (mst == SEC_E_OK) {
                    ULONG qop = 99;
                    SECURITY_STATUS vst = VerifySignature(&sctx, &sd, 1, &qop);
                    CHECK(vst == SEC_E_OK, "VerifySignature(65M) failed st=0x%08lx", vst);
                }
                VirtualFree(buf65, 0, MEM_RELEASE);
            }
        }
        if (has_cctx) DeleteSecurityContext(&cctx);
        if (has_sctx) DeleteSecurityContext(&sctx);
    }
    if (st == SEC_E_OK) FreeCredentialsHandle(&ccred);
    if (sst == SEC_E_OK) FreeCredentialsHandle(&scred);

    /* 4b. SspiMarshalAuthIdentity + SspiUnmarshalAuthIdentity with 2 MiB SspiAuthIdEx2 (> old 1 MiB cap) */
    {
        typedef SECURITY_STATUS (WINAPI *marshal_id_t)(void *, ULONG *, char **);
        typedef SECURITY_STATUS (WINAPI *unmarshal_id_t)(ULONG, char *, void **);
        typedef void (WINAPI *free_id_t)(void *);
        typedef void (WINAPI *local_free_t)(void *);
        HMODULE hsec = GetModuleHandleA("secur32.dll");
        marshal_id_t pMarshal = hsec ? (marshal_id_t)GetProcAddress(hsec, "SspiMarshalAuthIdentity") : NULL;
        unmarshal_id_t pUnmarshal = hsec ? (unmarshal_id_t)GetProcAddress(hsec, "SspiUnmarshalAuthIdentity") : NULL;
        free_id_t pFreeId = hsec ? (free_id_t)GetProcAddress(hsec, "SspiFreeAuthIdentity") : NULL;
        local_free_t pLocalFree = hsec ? (local_free_t)GetProcAddress(hsec, "SspiLocalFree") : NULL;
        if (pMarshal && pUnmarshal && pFreeId && pLocalFree) {
            struct {
                ULONG Version;
                ULONG cbHeaderLength;
                ULONG cbStructureLength;
                ULONG UserOffset;
                USHORT UserLength;
                ULONG DomainOffset;
                USHORT DomainLength;
                ULONG PackedCredentialsOffset;
                USHORT PackedCredentialsLength;
                ULONG Flags;
                ULONG PackageListOffset;
                USHORT PackageListLength;
            } hdr;
            const ULONG big_len = 2u * 1024u * 1024u;
            BYTE *id_mem = (BYTE *)VirtualAlloc(NULL, big_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(id_mem != NULL, "VirtualAlloc 2M auth id failed");
            if (id_mem) {
                memset(&hdr, 0, sizeof(hdr));
                hdr.Version = 0x201u; /* SEC_WINNT_AUTH_IDENTITY_VERSION_2 */
                hdr.cbHeaderLength = sizeof(hdr);
                hdr.cbStructureLength = big_len;
                hdr.UserOffset = sizeof(hdr);
                hdr.UserLength = 8; /* L"user" */
                hdr.Flags = 0x2u; /* SEC_WINNT_AUTH_IDENTITY_UNICODE */
                memcpy(id_mem, &hdr, sizeof(hdr));
                memcpy(id_mem + sizeof(hdr), L"user", 8);

                ULONG mlen = 0;
                char *mbytes = NULL;
                SECURITY_STATUS mst = pMarshal(id_mem, &mlen, &mbytes);
                CHECK(mst == SEC_E_OK && mbytes != NULL && mlen >= big_len,
                      "SspiMarshalAuthIdentity(2M) failed st=0x%08lx mlen=%lu", mst, mlen);
                if (mst == SEC_E_OK && mbytes) {
                    void *out_id = NULL;
                    SECURITY_STATUS ust = pUnmarshal(mlen, mbytes, &out_id);
                    CHECK(ust == SEC_E_OK && out_id != NULL,
                          "SspiUnmarshalAuthIdentity(2M) failed st=0x%08lx", ust);
                    if (out_id) pFreeId(out_id);
                    pLocalFree(mbytes);
                }
                /* R1 #2: cbStructureLength >= 0xFFFFFFF8 must not wrap 32-bit *out_len */
                hdr.cbStructureLength = 0xFFFFFFFCu;
                memcpy(id_mem, &hdr, sizeof(hdr));
                mlen = 0; mbytes = NULL;
                SECURITY_STATUS wst = pMarshal(id_mem, &mlen, &mbytes);
                CHECK(wst == SEC_E_INVALID_PARAMETER && mbytes == NULL,
                      "SspiMarshalAuthIdentity(0xFFFFFFFC) st=0x%08lx bytes=%p", wst, mbytes);
                if (mbytes) pLocalFree(mbytes);
                VirtualFree(id_mem, 0, MEM_RELEASE);
            }
        }
    }
}

/* ================================================================== 5. SIB-ALIM-14: usrmarshal.cpp > 64 MiB */
typedef struct { ULONG *flags; unsigned char *buf; void *obj; unsigned char *ret; } UmCallArg;
static void call_hglobal_unmarshal(void *p) { UmCallArg *a = (UmCallArg *)p; a->ret = HGLOBAL_UserUnmarshal(a->flags, a->buf, (HGLOBAL *)a->obj); }
static void call_bstr_unmarshal(void *p) { UmCallArg *a = (UmCallArg *)p; a->ret = BSTR_UserUnmarshal(a->flags, a->buf, (BSTR *)a->obj); }
static void call_sa_unmarshal(void *p) { UmCallArg *a = (UmCallArg *)p; a->ret = LPSAFEARRAY_UserUnmarshal(a->flags, a->buf, (LPSAFEARRAY *)a->obj); }

static void test_usrmarshal_over_64m(void)
{
    ULONG flags = MSHCTX_DIFFERENTMACHINE; /* bare ULONG => w.end == NULL */

    /* 5a. HGLOBAL_UserUnmarshal > 64 MiB */
    {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, SZ_65M);
        CHECK(hg != NULL, "GlobalAlloc 65M failed");
        if (hg) {
            BYTE *p = (BYTE *)GlobalLock(hg);
            p[0] = 0x11; p[SZ_65M - 1] = 0x99;
            GlobalUnlock(hg);

            ULONG wsz = HGLOBAL_UserSize(&flags, 0, &hg);
            BYTE *wire = (BYTE *)VirtualAlloc(NULL, wsz + 16, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(wire != NULL, "VirtualAlloc HGLOBAL wire failed");
            if (wire) {
                unsigned char *wend = HGLOBAL_UserMarshal(&flags, wire, &hg);
                CHECK(wend > wire, "HGLOBAL_UserMarshal failed");
                HGLOBAL out_hg = NULL;
                UmCallArg arg = { &flags, wire, &out_hg, NULL };
                struct seh_ctx sc = {0};
                int raised = seh_call(call_hglobal_unmarshal, &arg, &sc);
                CHECK(!raised && out_hg != NULL,
                      "HGLOBAL_UserUnmarshal(65M) raised=%d code=0x%08lx", raised, sc.code);
                if (!raised && out_hg) {
                    SIZE_T osz = GlobalSize(out_hg);
                    BYTE *op = (BYTE *)GlobalLock(out_hg);
                    CHECK(osz == SZ_65M && op && op[0] == 0x11 && op[SZ_65M - 1] == 0x99,
                          "HGLOBAL_UserUnmarshal(65M) data mismatch osz=%zu", osz);
                    if (op) GlobalUnlock(out_hg);
                    GlobalFree(out_hg);
                }
                VirtualFree(wire, 0, MEM_RELEASE);
            }
            GlobalFree(hg);
        }
    }

    /* 5b. BSTR_UserUnmarshal > 64 MiB (33M WCHARs = 66 MiB) */
    {
        const UINT nchars = 33u * 1024u * 1024u;
        BSTR bs = SysAllocStringLen(NULL, nchars);
        CHECK(bs != NULL, "SysAllocStringLen 33M failed");
        if (bs) {
            bs[0] = L'A';
            bs[nchars - 1] = L'Z';
            ULONG wsz = BSTR_UserSize(&flags, 0, &bs);
            BYTE *wire = (BYTE *)VirtualAlloc(NULL, wsz + 16, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(wire != NULL, "VirtualAlloc BSTR wire failed");
            if (wire) {
                unsigned char *wend = BSTR_UserMarshal(&flags, wire, &bs);
                CHECK(wend > wire, "BSTR_UserMarshal failed");
                BSTR out_bs = NULL;
                UmCallArg arg = { &flags, wire, &out_bs, NULL };
                struct seh_ctx sc = {0};
                int raised = seh_call(call_bstr_unmarshal, &arg, &sc);
                CHECK(!raised && out_bs != NULL,
                      "BSTR_UserUnmarshal(66M) raised=%d code=0x%08lx", raised, sc.code);
                if (!raised && out_bs) {
                    CHECK(SysStringLen(out_bs) == nchars && out_bs[0] == L'A' && out_bs[nchars - 1] == L'Z',
                          "BSTR_UserUnmarshal(66M) mismatch len=%u", SysStringLen(out_bs));
                    SysFreeString(out_bs);
                }
                VirtualFree(wire, 0, MEM_RELEASE);
            }
            SysFreeString(bs);
        }
    }

    /* 5c. LPSAFEARRAY_UserUnmarshal > 64 MiB */
    {
        SAFEARRAYBOUND bnd = { SZ_65M, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &bnd);
        CHECK(sa != NULL, "SafeArrayCreate(65M) failed");
        if (sa) {
            BYTE *pv = NULL;
            SafeArrayAccessData(sa, (void **)&pv);
            pv[0] = 0x33; pv[SZ_65M - 1] = 0x77;
            SafeArrayUnaccessData(sa);

            ULONG wsz = LPSAFEARRAY_UserSize(&flags, 0, &sa);
            BYTE *wire = (BYTE *)VirtualAlloc(NULL, wsz + 16, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(wire != NULL, "VirtualAlloc SAFEARRAY wire failed");
            if (wire) {
                unsigned char *wend = LPSAFEARRAY_UserMarshal(&flags, wire, &sa);
                CHECK(wend > wire, "LPSAFEARRAY_UserMarshal failed");
                SAFEARRAY *out_sa = NULL;
                UmCallArg arg = { &flags, wire, &out_sa, NULL };
                struct seh_ctx sc = {0};
                int raised = seh_call(call_sa_unmarshal, &arg, &sc);
                CHECK(!raised && out_sa != NULL,
                      "LPSAFEARRAY_UserUnmarshal(65M) raised=%d code=0x%08lx", raised, sc.code);
                if (!raised && out_sa) {
                    BYTE *opv = NULL;
                    SafeArrayAccessData(out_sa, (void **)&opv);
                    CHECK(opv && opv[0] == 0x33 && opv[SZ_65M - 1] == 0x77,
                          "LPSAFEARRAY_UserUnmarshal(65M) data mismatch");
                    SafeArrayUnaccessData(out_sa);
                    SafeArrayDestroy(out_sa);
                }
                VirtualFree(wire, 0, MEM_RELEASE);
            }
            SafeArrayDestroy(sa);
        }
    }

    /* 5d. Hostile truncated SAFEARRAY wire with bare flags (w.end == NULL) claiming 512M elements */
    {
        /* Allocate 1 page followed by unmapped/NOACCESS guard page so tt_mem_readable fails cleanly */
        BYTE *page = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
        if (page) {
            VirtualAlloc(page, 4096, MEM_COMMIT, PAGE_READWRITE);
            /* Build wireSAFEARRAY header claiming 0x20000000 VT_UI1 bytes at end of committed page */
            DWORD *w = (DWORD *)(page + 4096 - 64);
            w[0] = 1;            /* referent ID */
            w[1] = 1;            /* cDims (conformance) */
            w[2] = (0x0080u << 16) | 1u; /* wdims=1 (lo16), fFeatures=FADF_HAVEVARTYPE (hi16) */
            w[3] = 1;            /* cbElements = 1 */
            w[4] = (VT_UI1 << 16); /* cLocks=0, vt=VT_UI1 */
            w[5] = VT_I1;        /* SF_I1 (wire union disc = VT_I1) */
            w[6] = 0x20000000u;  /* cells = 512 MiB */
            w[7] = 0x12345678u;  /* non-null data ptr */
            w[8] = 0x20000000u;  /* rgsabound[0].cElements */
            w[9] = 0;            /* rgsabound[0].lLbound */
            w[10] = 0x20000000u; /* array conformance */
            SAFEARRAY *out_sa = NULL;
            UmCallArg arg = { &flags, (unsigned char *)w, &out_sa, NULL };
            struct seh_ctx sc = {0};
            int raised = seh_call(call_sa_unmarshal, &arg, &sc);
            CHECK(raised && sc.code == RPC_X_BAD_STUB_DATA && out_sa == NULL,
                  "Hostile truncated SAFEARRAY raised=%d code=%lu (expected %d)", raised, sc.code, RPC_X_BAD_STUB_DATA);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }
}

/* ================================================================== 6. SIB-ALIM-14: cfb.cpp virtual sparse FAT > cap */
typedef struct {
    ILockBytes iface;
    LONG refs;
    uint32_t nfat;
    uint32_t ndifat;
    uint32_t dir_sec;
    uint64_t total_size;
} SparseCfbLB;

static HRESULT WINAPI sclb_qi(ILockBytes *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ILockBytes)) {
        *out = This; InterlockedIncrement(&((SparseCfbLB *)This)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sclb_addref(ILockBytes *This) { return InterlockedIncrement(&((SparseCfbLB *)This)->refs); }
static ULONG WINAPI sclb_release(ILockBytes *This) { return InterlockedDecrement(&((SparseCfbLB *)This)->refs); }
static void wr16_le(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32_le(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }
static HRESULT WINAPI sclb_read_at(ILockBytes *This, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    SparseCfbLB *lb = (SparseCfbLB *)This;
    static const BYTE sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    const uint32_t ss = 4096u, per = 1024u;
    if (off.QuadPart >= lb->total_size) { if (pcbRead) *pcbRead = 0; return S_OK; }
    uint64_t avail = lb->total_size - off.QuadPart;
    ULONG take = cb < avail ? cb : (ULONG)avail;
    memset(pv, 0, take);

    /* Fill requested bytes sector-by-sector (header = sector -1, data = sector 0..) */
    uint64_t pos = off.QuadPart;
    BYTE *dst = (BYTE *)pv;
    ULONG rem = take;
    while (rem > 0) {
        uint64_t sec_idx = pos >> 12; /* 0 = header, s+1 = sector s */
        uint32_t in_sec = (uint32_t)(pos & 4095u);
        ULONG chunk = ss - in_sec;
        if (chunk > rem) chunk = rem;

        BYTE sec[4096];
        if (sec_idx == 0) {
            /* CFB v4 header */
            memset(sec, 0, sizeof(sec));
            memcpy(sec, sig, 8);
            wr16_le(sec + 0x18, 0x003E); /* minor */
            wr16_le(sec + 0x1A, 4);      /* major v4 */
            wr16_le(sec + 0x1C, 0xFFFE); /* byte order */
            wr16_le(sec + 0x1E, 12);     /* shift 4096 */
            wr16_le(sec + 0x20, 6);      /* mini shift 64 */
            wr32_le(sec + 0x28, 1);      /* dir sectors */
            wr32_le(sec + 0x2C, lb->nfat);
            wr32_le(sec + 0x30, lb->dir_sec);
            wr32_le(sec + 0x38, 4096);   /* mini cutoff */
            wr32_le(sec + 0x3C, 0xFFFFFFFEu); /* mf_start = ENDOFCHAIN */
            wr32_le(sec + 0x40, 0);      /* nmf */
            wr32_le(sec + 0x44, lb->ndifat ? 0u : 0xFFFFFFFEu); /* difat_start */
            wr32_le(sec + 0x48, lb->ndifat);
            for (uint32_t i = 0; i < 109; i++) {
                uint32_t fid = i < lb->nfat ? (lb->ndifat + i) : 0xFFFFFFFFu;
                wr32_le(sec + 0x4C + i * 4, fid);
            }
            memcpy(dst, sec + in_sec, chunk);
        } else {
            uint32_t s = (uint32_t)(sec_idx - 1);
            if (s < lb->ndifat) {
                /* DIFAT sector s */
                uint32_t base_fat = 109u + s * (per - 1u);
                for (uint32_t i = 0; i < per - 1u; i++) {
                    uint32_t idx = base_fat + i;
                    uint32_t v = idx < lb->nfat ? (lb->ndifat + idx) : 0xFFFFFFFFu;
                    wr32_le(sec + i * 4, v);
                }
                wr32_le(sec + (per - 1u) * 4, (s + 1u < lb->ndifat) ? (s + 1u) : 0xFFFFFFFEu);
                memcpy(dst, sec + in_sec, chunk);
            } else if (s < lb->ndifat + lb->nfat) {
                /* FAT sector k = s - ndifat: fast-fill FREESECT if beyond dir_sec */
                uint32_t k = s - lb->ndifat;
                uint32_t first_e = k * per;
                if (first_e > lb->dir_sec) {
                    memset(dst, 0xFF, chunk);
                } else {
                    for (uint32_t i = 0; i < per; i++) {
                        uint32_t e = first_e + i;
                        uint32_t v;
                        if (e < lb->ndifat) v = 0xFFFFFFFCu;       /* DIFSECT */
                        else if (e < lb->ndifat + lb->nfat) v = 0xFFFFFFFDu; /* FATSECT */
                        else if (e == lb->dir_sec) v = 0xFFFFFFFEu; /* ENDOFCHAIN */
                        else v = 0xFFFFFFFFu;                      /* FREESECT */
                        wr32_le(sec + i * 4, v);
                    }
                    memcpy(dst, sec + in_sec, chunk);
                }
            } else if (s == lb->dir_sec) {
                /* Directory sector: entry 0 = Root Entry */
                memset(sec, 0, sizeof(sec));
                static const WCHAR root_name[] = L"Root Entry";
                memcpy(sec, root_name, sizeof(root_name));
                wr16_le(sec + 64, sizeof(root_name));
                sec[66] = 5; /* T_ROOT */
                sec[67] = 1; /* black */
                wr32_le(sec + 68, 0xFFFFFFFFu); /* left */
                wr32_le(sec + 72, 0xFFFFFFFFu); /* right */
                wr32_le(sec + 76, 0xFFFFFFFFu); /* child */
                wr32_le(sec + 116, 0xFFFFFFFEu); /* start */
                memcpy(dst, sec + in_sec, chunk);
            }
        }
        pos += chunk;
        dst += chunk;
        rem -= chunk;
    }
    if (pcbRead) *pcbRead = take;
    return S_OK;
}
static HRESULT WINAPI sclb_write_at(ILockBytes *T, ULARGE_INTEGER o, const void *p, ULONG cb, ULONG *w) { (void)T;(void)o;(void)p;(void)cb;(void)w; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI sclb_flush(ILockBytes *T) { (void)T; return S_OK; }
static HRESULT WINAPI sclb_set_size(ILockBytes *T, ULARGE_INTEGER cb) { (void)T;(void)cb; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI sclb_lock(ILockBytes *T, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)T;(void)o;(void)cb;(void)t; return S_OK; }
static HRESULT WINAPI sclb_unlock(ILockBytes *T, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)T;(void)o;(void)cb;(void)t; return S_OK; }
static HRESULT WINAPI sclb_stat(ILockBytes *This, STATSTG *ps, DWORD fl)
{
    (void)fl;
    SparseCfbLB *lb = (SparseCfbLB *)This;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_LOCKBYTES;
    ps->cbSize.QuadPart = lb->total_size;
    return S_OK;
}
static ILockBytesVtbl g_sclb_vtbl = {
    sclb_qi, sclb_addref, sclb_release, sclb_read_at, sclb_write_at,
    sclb_flush, sclb_set_size, sclb_lock, sclb_unlock, sclb_stat
};

static void test_cfb_fat_over_cap(void)
{
    /* Exceeds old kMaxCfbMem on BOTH arches: 65 MiB on i386 (>64 MiB), 257 MiB on x64 (>256 MiB) */
#ifdef __x86_64__
    const uint32_t nfat = 65792u; /* 257 MiB FAT */
#else
    const uint32_t nfat = 16640u; /* 65 MiB FAT */
#endif
    const uint32_t ndifat = (nfat - 109u + 1022u) / 1023u;
    const uint32_t dir_sec = ndifat + nfat;

    SparseCfbLB lb;
    memset(&lb, 0, sizeof(lb));
    lb.iface.lpVtbl = &g_sclb_vtbl;
    lb.refs = 1;
    lb.nfat = nfat;
    lb.ndifat = ndifat;
    lb.dir_sec = dir_sec;
    lb.total_size = (uint64_t)(dir_sec + 2u) * 4096ull;

    IStorage *stg = NULL;
    HRESULT hr = StgOpenStorageOnILockBytes(&lb.iface, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL,
          "StgOpenStorageOnILockBytes(FAT=%u MiB) failed hr=0x%08lx", (unsigned)(nfat / 256u), hr);
    if (stg) IStorage_Release(stg);
}

/* ================================================================== 7. SIB-ALIM-14: ndr.cpp & ndr_ext.cpp > 64/256 MiB */
static void *__RPC_USER valloc_rpc(size_t n) { return VirtualAlloc(NULL, n ? n : 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); }
static void __RPC_USER vfree_rpc(void *p) { if (p) VirtualFree(p, 0, MEM_RELEASE); }

typedef struct {
    MIDL_STUB_MESSAGE *sm;
    unsigned char **pp;
    const unsigned char *fmt;
} NdrPtrUnmArg;
static void call_ndr_ptr_unm(void *arg)
{
    NdrPtrUnmArg *a = (NdrPtrUnmArg *)arg;
    NdrConformantStringUnmarshall(a->sm, a->pp, a->fmt, 1);
}

typedef struct {
    void *buf;
    unsigned int total;
    int stage;
} MesIncState;

static void __RPC_USER mes_read_cb(void *state, char **pbuf, unsigned int *psize)
{
    MesIncState *s = (MesIncState *)state;
    if (s->stage == 0) {
        s->stage = 1;
        *pbuf = (char *)s->buf;
        /* header is 16 bytes at offset 0 */
        *psize = 16;
    } else {
        *pbuf = (char *)s->buf + 16;
        *psize = s->total;
    }
}

typedef void (WINAPI *mes_decode2_t)(void *, const void *, const MIDL_STUB_DESC *, const unsigned char *, void *);
typedef RPC_STATUS (WINAPI *mes_inc3_t)(void *, void *, void **);
typedef RPC_STATUS (WINAPI *mes_free_t)(void *);

typedef struct {
    mes_decode2_t fn;
    void *handle;
    const MIDL_STUB_DESC *desc;
    const unsigned char *fmt;
    void *obj;
} MesDecArg;
static void call_mes_decode(void *arg)
{
    MesDecArg *a = (MesDecArg *)arg;
    a->fn(a->handle, NULL, a->desc, a->fmt, a->obj);
}

static void test_ndr_over_caps(void)
{
    /* 7a. NdrConformantStringUnmarshall: FC_C_CSTRING with max_count = 257 MiB, actual = 6 ("hello")
     * Tests BOTH ndr.cpp wire_memsize (old 64 MiB & 256 MiB caps) AND Eng::alloc (old 256 MiB cap). */
    {
        const DWORD max_cnt = 257u * 1024u * 1024u;
        BYTE wire[32];
        memset(wire, 0, sizeof(wire));
        wr32_le(wire + 0, max_cnt); /* max_count = 257 MiB */
        wr32_le(wire + 4, 0);       /* offset = 0 */
        wr32_le(wire + 8, 6);       /* actual_count = 6 */
        memcpy(wire + 12, "hello", 6);

        /* Format: FC_C_CSTRING (0x22), FC_PAD (0x5c) */
        static const unsigned char fmt[] = { 0x22, 0x5C };
        MIDL_STUB_DESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.pfnAllocate = valloc_rpc;
        desc.pfnFree = vfree_rpc;
        desc.Version = 0x50002;
        desc.pFormatTypes = fmt;

        RPC_MESSAGE rmsg;
        memset(&rmsg, 0, sizeof(rmsg));
        rmsg.Buffer = wire;
        rmsg.BufferLength = sizeof(wire);
        rmsg.DataRepresentation = 0x00000010u;

        MIDL_STUB_MESSAGE sm;
        memset(&sm, 0, sizeof(sm));
        sm.RpcMsg = &rmsg;
        sm.Buffer = wire;
        sm.BufferStart = wire;
        sm.BufferEnd = wire + sizeof(wire);
        sm.pfnAllocate = valloc_rpc;
        sm.pfnFree = vfree_rpc;
        sm.StubDesc = &desc;
        sm.IsClient = 0;

        unsigned char *out_str = NULL;
        NdrPtrUnmArg arg = { &sm, &out_str, fmt };
        struct seh_ctx sc = {0};
        int raised = seh_call(call_ndr_ptr_unm, &arg, &sc);
        CHECK(!raised && out_str != NULL && strcmp((char *)out_str, "hello") == 0,
              "NdrConformantStringUnmarshall(257M) raised=%d code=%lu str=%p", raised, sc.code, out_str);
        if (out_str) vfree_rpc(out_str);

        /* R1 #3: truncated 4-byte varying string buffer { max_count = 0x7FFFFFFF } and { 0xFFFFFFFF }
         * must fail with RPC_X_BAD_STUB_DATA before calling pfnAllocate (no 2 GiB alloc, no OOM code). */
        const DWORD bad_max[2] = { 0x7FFFFFFFu, 0xFFFFFFFFu };
        for (int bi = 0; bi < 2; bi++) {
            BYTE trunc4[4];
            wr32_le(trunc4, bad_max[bi]);
            rmsg.Buffer = trunc4;
            rmsg.BufferLength = sizeof(trunc4);
            sm.Buffer = trunc4;
            sm.BufferStart = trunc4;
            sm.BufferEnd = trunc4 + sizeof(trunc4);
            out_str = NULL;
            sc.code = 0;
            raised = seh_call(call_ndr_ptr_unm, &arg, &sc);
            CHECK(raised && sc.code == RPC_X_BAD_STUB_DATA && out_str == NULL,
                  "NdrConformantStringUnmarshall(4B trunc max=0x%08lx) raised=%d code=%lu out=%p",
                  (unsigned long)bad_max[bi], raised, sc.code, out_str);
            if (out_str) vfree_rpc(out_str);
        }
    }

    /* 7b. NdrMesTypeDecode2 incremental pickle with payload_len = 257 MiB (> old 256 MiB cap in ndr_ext.cpp) */
    {
        HMODULE hrpc = GetModuleHandleA("rpcrt4.dll");
        mes_inc3_t pCreate3 = hrpc ? (mes_inc3_t)GetProcAddress(hrpc, "MesDecodeIncrementalHandleCreate") : NULL;
        mes_decode2_t pDecode = hrpc ? (mes_decode2_t)GetProcAddress(hrpc, "NdrMesTypeDecode2") : NULL;
        mes_free_t pFree = hrpc ? (mes_free_t)GetProcAddress(hrpc, "MesHandleFree") : NULL;
        if (pCreate3 && pDecode && pFree) {
            const unsigned int plen = 257u * 1024u * 1024u;
            BYTE *big = (BYTE *)VirtualAlloc(NULL, 16u + plen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(big != NULL, "VirtualAlloc 257M for MES failed");
            if (big) {
                /* Common pickle header (8 bytes): version=1, endian=0x10, common_hdr_len=8 */
                big[0] = 1; big[1] = 0x10; wr16_le(big + 2, 8); wr32_le(big + 4, 0xCCCCCCCCu);
                /* Type header (8 bytes): payload_len = 257 MiB */
                wr32_le(big + 8, plen); wr32_le(big + 12, 0);
                /* Payload: LONG 0x12345678 at offset 16 */
                wr32_le(big + 16, 0x12345678u);

                MesIncState st = { big, plen, 0 };
                void *mh = NULL;
                RPC_STATUS rst = pCreate3(&st, (void *)mes_read_cb, &mh);
                CHECK(rst == RPC_S_OK && mh != NULL, "MesDecodeIncrementalHandleCreate failed st=%ld", rst);
                if (rst == RPC_S_OK && mh) {
                    /* Type format: FC_STRUCT (0x15), align=3, size=4, FC_LONG (0x08), FC_END (0x5B) */
                    static const unsigned char fmt[] = { 0x15, 0x03, 0x04, 0x00, 0x08, 0x5B };
                    MIDL_STUB_DESC desc;
                    memset(&desc, 0, sizeof(desc));
                    desc.pfnAllocate = valloc_rpc;
                    desc.pfnFree = vfree_rpc;
                    desc.Version = 0x50002;
                    desc.pFormatTypes = fmt;

                    uint32_t val = 0;
                    MesDecArg da = { pDecode, mh, &desc, fmt, &val };
                    struct seh_ctx sc = {0};
                    int raised = seh_call(call_mes_decode, &da, &sc);
                    CHECK(!raised && val == 0x12345678u,
                          "NdrMesTypeDecode2(257M payload) raised=%d code=%lu val=0x%08lx", raised, sc.code, (unsigned long)val);
                    pFree(mh);
                }
                VirtualFree(big, 0, MEM_RELEASE);
            }
        }
    }
}

/* ================================================================== 8. SIB-ALIM-14: rpc_rt.cpp > 128 MiB LRPC message */
static const GUID IID_ALIM_RPC = { 0x7a4e1440, 0x1234, 0x4567, { 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };
static volatile DWORD g_srv_got_len = 0;
static volatile BYTE g_srv_first = 0, g_srv_last = 0;

static void __RPC_STUB alim_srv_dispatch(PRPC_MESSAGE msg)
{
    g_srv_got_len = msg->BufferLength;
    if (msg->Buffer && msg->BufferLength >= 2) {
        const BYTE *b = (const BYTE *)msg->Buffer;
        g_srv_first = b[0];
        g_srv_last = b[msg->BufferLength - 1];
    }
    msg->BufferLength = 4;
    if (I_RpcGetBuffer(msg) == RPC_S_OK && msg->Buffer)
        wr32_le((BYTE *)msg->Buffer, 0xCAFEBABEu);
}

static RPC_DISPATCH_FUNCTION g_alim_disp_fns[1] = { alim_srv_dispatch };
static RPC_DISPATCH_TABLE g_alim_disp_tbl = { 1, g_alim_disp_fns, 0 };
static const RPC_SYNTAX_IDENTIFIER g_ndr_syntax = { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } };

static void test_rpc_msg_over_128m(void)
{
    RPC_SERVER_INTERFACE srv_if;
    memset(&srv_if, 0, sizeof(srv_if));
    srv_if.Length = sizeof(srv_if);
    srv_if.InterfaceId.SyntaxGUID = IID_ALIM_RPC;
    srv_if.InterfaceId.SyntaxVersion.MajorVersion = 1;
    srv_if.TransferSyntax = g_ndr_syntax;
    srv_if.DispatchTable = &g_alim_disp_tbl;

    RPC_CLIENT_INTERFACE cli_if;
    memset(&cli_if, 0, sizeof(cli_if));
    cli_if.Length = sizeof(cli_if);
    cli_if.InterfaceId = srv_if.InterfaceId;
    cli_if.TransferSyntax = g_ndr_syntax;

    char ep[64];
    wsprintfA(ep, "alim_rpc_1440_%lu", GetCurrentProcessId());
    RPC_STATUS st = RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 4, (RPC_CSTR)ep, NULL);
    CHECK(st == RPC_S_OK, "RpcServerUseProtseqEpA failed st=%ld", st);
    st = RpcServerRegisterIf(&srv_if, NULL, NULL);
    CHECK(st == RPC_S_OK, "RpcServerRegisterIf failed st=%ld", st);
    st = RpcServerListen(1, 4, TRUE);
    CHECK(st == RPC_S_OK || st == RPC_S_ALREADY_LISTENING, "RpcServerListen failed st=%ld", st);

    RPC_CSTR sb = NULL;
    RPC_BINDING_HANDLE bh = NULL;
    st = RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sb);
    CHECK(st == RPC_S_OK && sb, "RpcStringBindingComposeA failed st=%ld", st);
    if (sb) {
        st = RpcBindingFromStringBindingA(sb, &bh);
        RpcStringFreeA(&sb);
    }
    CHECK(st == RPC_S_OK && bh, "RpcBindingFromStringBindingA failed st=%ld", st);

    if (bh) {
        const DWORD big_len = 129u * 1024u * 1024u;
        RPC_MESSAGE msg;
        memset(&msg, 0, sizeof(msg));
        msg.Handle = bh;
        msg.DataRepresentation = 0x00000010u;
        msg.BufferLength = big_len;
        msg.ProcNum = 0;
        msg.RpcInterfaceInformation = &cli_if;
        st = I_RpcGetBuffer(&msg);
        CHECK(st == RPC_S_OK && msg.Buffer != NULL, "I_RpcGetBuffer(129M) failed st=%ld", st);
        if (st == RPC_S_OK && msg.Buffer) {
            BYTE *b = (BYTE *)msg.Buffer;
            b[0] = 0x42;
            b[big_len - 1] = 0x24;
            st = I_RpcSendReceive(&msg);
            CHECK(st == RPC_S_OK, "I_RpcSendReceive(129M) failed st=%ld", st);
            if (st == RPC_S_OK) {
                CHECK(g_srv_got_len == big_len && g_srv_first == 0x42 && g_srv_last == 0x24,
                      "RPC server got len=%lu first=0x%02x last=0x%02x",
                      g_srv_got_len, g_srv_first, g_srv_last);
                CHECK(msg.BufferLength == 4 && msg.Buffer && *(uint32_t *)msg.Buffer == 0xCAFEBABEu,
                      "RPC reply mismatch len=%lu", msg.BufferLength);
            }
            I_RpcFreeBuffer(&msg);
        }
        RpcBindingFree(&bh);
    }

    RpcMgmtStopServerListening(NULL);
    RpcServerUnregisterIf(&srv_if, NULL, TRUE);
}

/* ================================================================== 9. NDR alloc_out: >256 MiB passthrough + 2 GiB wire-limit pre-check */
static volatile size_t g_oom_probe_seen = 0;
static volatile int g_ndr_out_srv_called = 0;

static void *__RPC_USER oom_probe_alloc(size_t n)
{
    g_oom_probe_seen = n;
    return NULL;
}
static void __RPC_USER oom_probe_free(void *p) { (void)p; }
static void WINAPI dummy_out_srv_fn(LONG n, BYTE *buf) { (void)n; (void)buf; g_ndr_out_srv_called++; }

static void call_ndr_srv2(void *arg)
{
    NdrServerCall2((PRPC_MESSAGE)arg);
}

static void test_ndr_alloc_out_bounds(void)
{
    /* /Oicf proc 0: void f([in] LONG n, [out, size_is(n)] BYTE *buf) */
    const unsigned short psize = (unsigned short)sizeof(void *);
    unsigned char proc_fmt[24];
    memset(proc_fmt, 0, sizeof(proc_fmt));
    proc_fmt[0] = 0x33; /* FC_AUTO_HANDLE */
    proc_fmt[1] = 0x00;
    proc_fmt[4] = (unsigned char)(psize * 2u);
    proc_fmt[5] = 0;
    proc_fmt[10] = 0x00; /* oi2 = 0 (4-byte corr desc) */
    proc_fmt[11] = 2;    /* nparams = 2 */
    /* param 0: [in] LONG n at offset 0 (P_IN=0x08 | P_BASE=0x40) */
    proc_fmt[12] = 0x48; proc_fmt[13] = 0x00;
    proc_fmt[14] = 0x00; proc_fmt[15] = 0x00;
    proc_fmt[16] = 0x08; proc_fmt[17] = 0x00; /* FC_LONG */
    /* param 1: [out, size_is(n)] BYTE *buf at offset psize (P_OUT=0x10 | P_SIMPLEREF=0x100) */
    proc_fmt[18] = 0x10; proc_fmt[19] = 0x01;
    proc_fmt[20] = (unsigned char)psize; proc_fmt[21] = 0x00;
    proc_fmt[22] = 0x00; proc_fmt[23] = 0x00; /* type offset 0 */

    /* type 0: FC_CARRAY (0x1b), align 0, elem_size 1, corr(0x28, 0, off=0), FC_CHAR (0x02), FC_END (0x5b) */
    static const unsigned char type_fmt[] = { 0x1b, 0x00, 0x01, 0x00, 0x28, 0x00, 0x00, 0x00, 0x02, 0x5b };
    static const unsigned short fmt_offs[1] = { 0 };
    SERVER_ROUTINE srv_routines[1] = { (SERVER_ROUTINE)dummy_out_srv_fn };

    MIDL_STUB_DESC desc;
    memset(&desc, 0, sizeof(desc));
    desc.pfnAllocate = oom_probe_alloc;
    desc.pfnFree = oom_probe_free;
    desc.Version = 0x50002;
    desc.pFormatTypes = type_fmt;

    MIDL_SERVER_INFO sinfo;
    memset(&sinfo, 0, sizeof(sinfo));
    sinfo.pStubDesc = &desc;
    sinfo.DispatchTable = srv_routines;
    sinfo.ProcString = proc_fmt;
    sinfo.FmtStringOffset = fmt_offs;

    RPC_DISPATCH_FUNCTION disp_fns[1] = { NdrServerCall2 };
    RPC_DISPATCH_TABLE disp_tbl = { 1, disp_fns, 0 };
    RPC_SERVER_INTERFACE srv_if;
    memset(&srv_if, 0, sizeof(srv_if));
    srv_if.Length = sizeof(srv_if);
    srv_if.DispatchTable = &disp_tbl;
    srv_if.InterpreterInfo = &sinfo;

    /* 9a. n = 257 MiB (> old 256 MiB cap): alloc_out must reach pfnAllocate(257 MiB) and raise RPC_S_OUT_OF_MEMORY cleanly */
    {
        uint64_t wire_aligned = 0;
        wr32_le((BYTE *)&wire_aligned, 257u * 1024u * 1024u);
        RPC_MESSAGE msg;
        memset(&msg, 0, sizeof(msg));
        msg.Buffer = &wire_aligned;
        msg.BufferLength = 4;
        msg.DataRepresentation = 0x10;
        msg.RpcInterfaceInformation = &srv_if;
        g_oom_probe_seen = 0;
        g_ndr_out_srv_called = 0;
        struct seh_ctx sc = {0};
        int raised = seh_call(call_ndr_srv2, &msg, &sc);
        CHECK(raised && sc.code == RPC_S_OUT_OF_MEMORY && g_oom_probe_seen == (257u * 1024u * 1024u) && g_ndr_out_srv_called == 0,
              "NdrServerCall2(out 257M) raised=%d code=%lu seen=%lu called=%d",
              raised, sc.code, (unsigned long)g_oom_probe_seen, g_ndr_out_srv_called);
    }

    /* 9b. n = 0x7FFFFFFF (exceeds 0x7FFFFFF0 - 4 wire limit): rejected BEFORE pfnAllocate and server routine */
    {
        uint64_t wire_aligned = 0;
        wr32_le((BYTE *)&wire_aligned, 0x7FFFFFFFu);
        RPC_MESSAGE msg;
        memset(&msg, 0, sizeof(msg));
        msg.Buffer = &wire_aligned;
        msg.BufferLength = 4;
        msg.DataRepresentation = 0x10;
        msg.RpcInterfaceInformation = &srv_if;
        g_oom_probe_seen = 0;
        g_ndr_out_srv_called = 0;
        struct seh_ctx sc = {0};
        int raised = seh_call(call_ndr_srv2, &msg, &sc);
        CHECK(raised && sc.code == RPC_S_OUT_OF_MEMORY && g_oom_probe_seen == 0 && g_ndr_out_srv_called == 0,
              "NdrServerCall2(out 2G-1) raised=%d code=%lu seen=%lu called=%d",
              raised, sc.code, (unsigned long)g_oom_probe_seen, g_ndr_out_srv_called);
    }
}

#ifdef _WIN64
/* ================================================================== 10. ORPC Wr::put 2 GiB wire bound (x64) */
static int run_orpc_stream_server(const char *obj_path, const char *ready_ev, const char *done_ev)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IStream *mem_stm = NULL, *marshal_stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &mem_stm);
    if (SUCCEEDED(hr) && mem_stm)
        hr = CreateStreamOnHGlobal(NULL, TRUE, &marshal_stm);
    if (SUCCEEDED(hr) && marshal_stm) {
        hr = CoMarshalInterface(marshal_stm, &IID_IStream, (IUnknown *)mem_stm, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
        if (SUCCEEDED(hr)) {
            HGLOBAL hg = NULL;
            if (SUCCEEDED(GetHGlobalFromStream(marshal_stm, &hg)) && hg) {
                SIZE_T sz = GlobalSize(hg);
                void *p = GlobalLock(hg);
                if (p && sz) {
                    HANDLE hf = CreateFileA(obj_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (hf != INVALID_HANDLE_VALUE) {
                        DWORD wr = 0;
                        WriteFile(hf, p, (DWORD)sz, &wr, NULL);
                        CloseHandle(hf);
                    }
                    GlobalUnlock(hg);
                }
            }
        }
        IStream_Release(marshal_stm);
    }
    HANDLE hready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_ev);
    HANDLE hdone = OpenEventA(SYNCHRONIZE, FALSE, done_ev);
    if (hready) { SetEvent(hready); CloseHandle(hready); }
    if (hdone) { WaitForSingleObject(hdone, 15000); CloseHandle(hdone); }
    if (mem_stm) IStream_Release(mem_stm);
    CoUninitialize();
    return 0;
}

static void test_orpc_wr_wire_limit_x64(void)
{
    char tmp_dir[MAX_PATH], obj_path[MAX_PATH], exe_path[MAX_PATH], cmd[MAX_PATH * 3];
    char ready_ev[64], done_ev[64];
    DWORD pid = GetCurrentProcessId();
    GetTempPathA(sizeof(tmp_dir), tmp_dir);
    wsprintfA(obj_path, "%salim_orpc_%lu.bin", tmp_dir, pid);
    wsprintfA(ready_ev, "Local\\alim_orpc_r_%lu", pid);
    wsprintfA(done_ev, "Local\\alim_orpc_d_%lu", pid);
    HANDLE hready = CreateEventA(NULL, TRUE, FALSE, ready_ev);
    HANDLE hdone = CreateEventA(NULL, TRUE, FALSE, done_ev);
    CHECK(hready != NULL && hdone != NULL, "CreateEventA failed");
    if (!hready || !hdone) {
        if (hready) CloseHandle(hready);
        if (hdone) CloseHandle(hdone);
        return;
    }

    GetModuleFileNameA(NULL, exe_path, sizeof(exe_path));
    wsprintfA(cmd, "\"%s\" --orpc-stm \"%s\" %s %s", exe_path, obj_path, ready_ev, done_ev);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(--orpc-stm) failed err=%lu", GetLastError());
    if (ok) {
        DWORD w = WaitForSingleObject(hready, 10000);
        CHECK(w == WAIT_OBJECT_0, "orpc child ready wait=%lu", w);
        if (w == WAIT_OBJECT_0) {
            HANDLE hf = CreateFileA(obj_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD fsz = GetFileSize(hf, NULL);
                HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, fsz);
                if (hg) {
                    void *p = GlobalLock(hg);
                    DWORD rd = 0;
                    ReadFile(hf, p, fsz, &rd, NULL);
                    GlobalUnlock(hg);
                    IStream *mstm = NULL;
                    if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &mstm)) && mstm) {
                        IStream *remote = NULL;
                        HRESULT hr = CoUnmarshalInterface(mstm, &IID_IStream, (void **)&remote);
                        CHECK(SUCCEEDED(hr) && remote != NULL, "CoUnmarshalInterface(IStream) hr=0x%08lx", hr);
                        if (SUCCEEDED(hr) && remote) {
                            ULONG written = 0;
                            hr = IStream_Write(remote, "hi", 2, &written);
                            CHECK(hr == S_OK && written == 2, "remote IStream::Write(2B) hr=0x%08lx wr=%lu", hr, written);
                            /* 0x7FFFFFE0 + 48B Hdr + 5B carray framing > 0x7FFFFFFF: Wr::put must reject with
                             * E_OUTOFMEMORY before allocating 2 GiB or dropping the connection. */
                            void *big = VirtualAlloc(NULL, 0x7FFFFFE0u, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
                            CHECK(big != NULL, "VirtualAlloc(2G RO) failed err=%lu", GetLastError());
                            if (big) {
                                written = 99;
                                hr = IStream_Write(remote, big, 0x7FFFFFE0u, &written);
                                CHECK(hr == E_OUTOFMEMORY, "remote IStream::Write(2G-32) hr=0x%08lx want E_OUTOFMEMORY", hr);
                                VirtualFree(big, 0, MEM_RELEASE);
                            }
                            written = 0;
                            hr = IStream_Write(remote, "ok", 2, &written);
                            CHECK(hr == S_OK && written == 2, "remote IStream::Write(after 2G OOM) hr=0x%08lx wr=%lu", hr, written);
                            IStream_Release(remote);
                        }
                        IStream_Release(mstm);
                    } else GlobalFree(hg);
                }
                CloseHandle(hf);
            }
        }
        SetEvent(hdone);
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DeleteFileA(obj_path);
    CloseHandle(hready);
    CloseHandle(hdone);
}
#endif

int main(int argc, char **argv)
{
#ifdef _WIN64
    if (argc == 5 && strcmp(argv[1], "--orpc-stm") == 0)
        return run_orpc_stream_server(argv[2], argv[3], argv[4]);
#else
    (void)argc; (void)argv;
#endif
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    PCCERT_CONTEXT cert = make_self_signed_cert(L"CN=localhost");
    CHECK(cert != NULL, "make_self_signed_cert failed err=%lu", GetLastError());
    if (cert) {
        test_cert_dup_store_closed(cert);
        test_crypto_hmac_key_over_1m();
        test_crypt32_over_64m(cert);
        test_schannel_over_64m(cert);
        CertFreeCertificateContext(cert);
    }
    test_usrmarshal_over_64m();
    test_cfb_fat_over_cap();
    test_ndr_over_caps();
    test_rpc_msg_over_128m();
    test_ndr_alloc_out_bounds();
#ifdef _WIN64
    test_orpc_wr_wire_limit_x64();
#endif

    CoUninitialize();
    if (g_fails) {
        printf("TEST_ALIM_CRRPC_1440 FAILED (%ld)\n", g_fails);
        return 1;
    }
    printf("TEST_ALIM_CRRPC_1440 OK\n");
    return 0;
}
