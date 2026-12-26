/*
 * test_h14f_schan_1440.c — Hunt-14 Priority #3B regression tests (schannel.cpp & file_path.cpp):
 *  - H14F-3:  InitializeSecurityContext / AcceptSecurityContext scan for SECBUFFER_EMPTY
 *             instead of hardcoding in_s.guest[1] for SECBUFFER_EXTRA / SECBUFFER_MISSING.
 *  - H14F-14: QuerySecurityPackageInfoW/A, EnumerateSecurityPackagesW/A, and
 *             AcquireCredentialsHandleW/A probe guest pointers instead of faulting.
 *  - H14F-13: CopyFileExW/A and CopyFile2 validate progress callbacks with tt_code_callable
 *             and probe pbCancel / COPYFILE2_EXTENDED_PARAMETERS safely (including mid-copy
 *             PAGE_NOACCESS on pbCancel and NX/unmapped progress callbacks).
 */
#define SECURITY_WIN32
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SECBUFFER_APPLICATION_PROTOCOLS
#define SECBUFFER_APPLICATION_PROTOCOLS 18
#endif
#ifndef SP_PROT_TLS1_2_CLIENT
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#endif
#ifndef SP_PROT_TLS1_2_SERVER
#define SP_PROT_TLS1_2_SERVER 0x00000400
#endif

static int g_checks = 0, g_fail = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fail++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ------------------------------------------------------------------ H14F-3 */

static PCCERT_CONTEXT make_self_signed_cert(void)
{
    BYTE name[128];
    DWORD len = sizeof name;
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    WCHAR cont[64];
    swprintf(cont, 64, L"h14f_schan_%lu", (unsigned long)GetCurrentProcessId());
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=h14f.local", CERT_X500_NAME_STR, NULL, name, &len, NULL) ||
        !CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) ||
        !CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key))
        return NULL;
    CryptDestroyKey(key);
    CERT_NAME_BLOB subj = { len, name };
    CRYPT_KEY_PROV_INFO kpi = { cont, (WCHAR *)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    PCCERT_CONTEXT cc = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    CryptReleaseContext(prov, 0);
    return cc;
}

static void test_h14f3_secbuffer_scan(void)
{
    PCCERT_CONTEXT cert = make_self_signed_cert();
    CHECK(cert != NULL, "make_self_signed_cert failed");
    if (!cert) return;

    SCHANNEL_CRED cc_cfg;
    memset(&cc_cfg, 0, sizeof cc_cfg);
    cc_cfg.dwVersion = SCHANNEL_CRED_VERSION;
    cc_cfg.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    cc_cfg.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;

    SCHANNEL_CRED sc_cfg;
    memset(&sc_cfg, 0, sizeof sc_cfg);
    sc_cfg.dwVersion = SCHANNEL_CRED_VERSION;
    sc_cfg.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    sc_cfg.cCreds = 1;
    sc_cfg.paCred = &cert;

    CredHandle ccred = { 0, 0 }, scred = { 0, 0 };
    TimeStamp ttl;
    SECURITY_STATUS st;
    st = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc_cfg, NULL, NULL, &ccred, &ttl);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandleW client: %#lx", (unsigned long)st);
    st = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc_cfg, NULL, NULL, &scred, &ttl);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandleW server: %#lx", (unsigned long)st);
    if (st != SEC_E_OK) {
        CertFreeCertificateContext(cert);
        return;
    }

    static BYTE c_tok[16384], s_tok[16384], scratch[16384], with_extra[16384];
    /* Valid ALPN buffer layout: total=16, ext_type=2 (HTTP/2), list_len=8, "h2" (0x02,'h','2') */
    BYTE alpn_buf[16] = { 12, 0, 0, 0, 2, 0, 0, 0, 3, 0, 2, 'h', '2', 0, 0, 0 };
    const ULONG alpn_len = sizeof alpn_buf;

    /* Step 1: Client generates ClientHello */
    CtxtHandle cctx = { 0, 0 }, sctx = { 0, 0 };
    ULONG attr = 0;
    SecBuffer out_c = { sizeof c_tok, SECBUFFER_TOKEN, c_tok };
    SecBufferDesc out_cd = { SECBUFFER_VERSION, 1, &out_c };
    st = InitializeSecurityContextW(&ccred, NULL, (WCHAR *)L"h14f.local",
                                    ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION,
                                    0, SECURITY_NATIVE_DREP, NULL, 0, &cctx, &out_cd, &attr, &ttl);
    CHECK(st == SEC_I_CONTINUE_NEEDED && out_c.cbBuffer > 20, "ClientHello: st=%#lx len=%lu",
          (unsigned long)st, (unsigned long)out_c.cbBuffer);
    ULONG clen = out_c.cbBuffer;

    /* 1a-i: AcceptSecurityContext (initial) SECBUFFER_MISSING with [TOKEN, ALPN, EMPTY] */
    {
        CtxtHandle tmp_s = { 0, 0 };
        SecBuffer inb[3] = {
            { clen - 7, SECBUFFER_TOKEN, c_tok },
            { alpn_len, SECBUFFER_APPLICATION_PROTOCOLS, alpn_buf },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc ind = { SECBUFFER_VERSION, 3, inb };
        SecBuffer outb = { sizeof scratch, SECBUFFER_TOKEN, scratch };
        SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
        st = AcceptSecurityContext(&scred, NULL, &ind, ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM,
                                   SECURITY_NATIVE_DREP, &tmp_s, &outd, &attr, &ttl);
        CHECK(st == SEC_E_INCOMPLETE_MESSAGE, "srv init missing [TOK,ALPN,EMPTY]: st=%#lx", (unsigned long)st);
        CHECK(inb[1].BufferType == SECBUFFER_APPLICATION_PROTOCOLS && inb[1].cbBuffer == alpn_len,
              "srv init missing clobbered ALPN slot: type=%lu cb=%lu", (unsigned long)inb[1].BufferType, (unsigned long)inb[1].cbBuffer);
        CHECK(inb[2].BufferType == SECBUFFER_MISSING && inb[2].cbBuffer == 7,
              "srv init missing expected slot 2 MISSING(7): type=%lu cb=%lu", (unsigned long)inb[2].BufferType, (unsigned long)inb[2].cbBuffer);
    }

    /* 1a-ii: AcceptSecurityContext (initial) SECBUFFER_MISSING with reversed [EMPTY, TOKEN] */
    {
        CtxtHandle tmp_s = { 0, 0 };
        SecBuffer inb[2] = {
            { 0, SECBUFFER_EMPTY, NULL },
            { clen - 9, SECBUFFER_TOKEN, c_tok }
        };
        SecBufferDesc ind = { SECBUFFER_VERSION, 2, inb };
        SecBuffer outb = { sizeof scratch, SECBUFFER_TOKEN, scratch };
        SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
        st = AcceptSecurityContext(&scred, NULL, &ind, ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM,
                                   SECURITY_NATIVE_DREP, &tmp_s, &outd, &attr, &ttl);
        CHECK(st == SEC_E_INCOMPLETE_MESSAGE, "srv init missing [EMPTY,TOK]: st=%#lx", (unsigned long)st);
        CHECK(inb[0].BufferType == SECBUFFER_MISSING && inb[0].cbBuffer == 9,
              "srv init missing expected slot 0 MISSING(9): type=%lu cb=%lu", (unsigned long)inb[0].BufferType, (unsigned long)inb[0].cbBuffer);
        CHECK(inb[1].BufferType == SECBUFFER_TOKEN && inb[1].cbBuffer == clen - 9,
              "srv init missing clobbered TOKEN slot 1: type=%lu cb=%lu", (unsigned long)inb[1].BufferType, (unsigned long)inb[1].cbBuffer);
    }

    /* 1b-i: AcceptSecurityContext (initial) SECBUFFER_EXTRA with NO EMPTY slot [TOKEN, ALPN] -> ALPN untouched */
    memcpy(with_extra, c_tok, clen);
    memset(with_extra + clen, 0xAA, 13);
    {
        CtxtHandle tmp_s = { 0, 0 };
        SecBuffer inb[2] = {
            { clen + 13, SECBUFFER_TOKEN, with_extra },
            { alpn_len, SECBUFFER_APPLICATION_PROTOCOLS, alpn_buf }
        };
        SecBufferDesc ind = { SECBUFFER_VERSION, 2, inb };
        SecBuffer outb = { sizeof scratch, SECBUFFER_TOKEN, scratch };
        SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
        st = AcceptSecurityContext(&scred, NULL, &ind, ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM,
                                   SECURITY_NATIVE_DREP, &tmp_s, &outd, &attr, &ttl);
        CHECK(st == SEC_I_CONTINUE_NEEDED, "srv init extra [TOK,ALPN] no empty: st=%#lx", (unsigned long)st);
        CHECK(inb[1].BufferType == SECBUFFER_APPLICATION_PROTOCOLS && inb[1].cbBuffer == alpn_len,
              "srv init extra clobbered ALPN slot 1: type=%lu cb=%lu", (unsigned long)inb[1].BufferType, (unsigned long)inb[1].cbBuffer);
        if (!FAILED(st)) DeleteSecurityContext(&tmp_s);
    }

    /* 1b-ii: AcceptSecurityContext (initial) SECBUFFER_EXTRA with [TOKEN, ALPN, EMPTY] -> slot 2 gets EXTRA(13) */
    ULONG slen = 0;
    {
        SecBuffer inb[3] = {
            { clen + 13, SECBUFFER_TOKEN, with_extra },
            { alpn_len, SECBUFFER_APPLICATION_PROTOCOLS, alpn_buf },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc ind = { SECBUFFER_VERSION, 3, inb };
        SecBuffer outb = { sizeof s_tok, SECBUFFER_TOKEN, s_tok };
        SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
        st = AcceptSecurityContext(&scred, NULL, &ind, ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM,
                                   SECURITY_NATIVE_DREP, &sctx, &outd, &attr, &ttl);
        CHECK(st == SEC_I_CONTINUE_NEEDED && outb.cbBuffer > 20, "srv init extra [TOK,ALPN,EMPTY]: st=%#lx out=%lu",
              (unsigned long)st, (unsigned long)outb.cbBuffer);
        CHECK(inb[1].BufferType == SECBUFFER_APPLICATION_PROTOCOLS && inb[1].cbBuffer == alpn_len,
              "srv init extra clobbered ALPN slot 1: type=%lu cb=%lu", (unsigned long)inb[1].BufferType, (unsigned long)inb[1].cbBuffer);
        CHECK(inb[2].BufferType == SECBUFFER_EXTRA && inb[2].cbBuffer == 13,
              "srv init extra expected slot 2 EXTRA(13): type=%lu cb=%lu", (unsigned long)inb[2].BufferType, (unsigned long)inb[2].cbBuffer);
        slen = outb.cbBuffer;
    }

    /* 1c-i: InitializeSecurityContext SECBUFFER_MISSING with reversed [EMPTY, TOKEN] */
    {
        /* Truncate the first record of ServerHello so complete_records returns 0 */
        ULONG rec1_len = 5u + (((ULONG)s_tok[3] << 8) | (ULONG)s_tok[4]);
        ULONG cut = rec1_len > 5 ? rec1_len - 5 : 2;
        ULONG want_miss = rec1_len - cut;
        SecBuffer inb[2] = {
            { 0, SECBUFFER_EMPTY, NULL },
            { cut, SECBUFFER_TOKEN, s_tok }
        };
        SecBufferDesc ind = { SECBUFFER_VERSION, 2, inb };
        SecBuffer outb = { sizeof scratch, SECBUFFER_TOKEN, scratch };
        SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
        st = InitializeSecurityContextW(&ccred, &cctx, (WCHAR *)L"h14f.local",
                                        ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION,
                                        0, SECURITY_NATIVE_DREP, &ind, 0, &cctx, &outd, &attr, &ttl);
        CHECK(st == SEC_E_INCOMPLETE_MESSAGE, "cli missing [EMPTY,TOK]: st=%#lx", (unsigned long)st);
        CHECK(inb[0].BufferType == SECBUFFER_MISSING && inb[0].cbBuffer == want_miss,
              "cli missing expected slot 0 MISSING(%lu): type=%lu cb=%lu",
              (unsigned long)want_miss, (unsigned long)inb[0].BufferType, (unsigned long)inb[0].cbBuffer);
        CHECK(inb[1].BufferType == SECBUFFER_TOKEN && inb[1].cbBuffer == cut,
              "cli missing clobbered TOKEN slot 1: type=%lu cb=%lu", (unsigned long)inb[1].BufferType, (unsigned long)inb[1].cbBuffer);
    }

    /* 1c-ii: InitializeSecurityContext SECBUFFER_EXTRA with [TOKEN, ALPN, EMPTY] */
    memcpy(with_extra, s_tok, slen);
    memset(with_extra + slen, 0xBB, 9);
    ULONG clen2 = 0;
    {
        SecBuffer inb[3] = {
            { slen + 9, SECBUFFER_TOKEN, with_extra },
            { alpn_len, SECBUFFER_APPLICATION_PROTOCOLS, alpn_buf },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc ind = { SECBUFFER_VERSION, 3, inb };
        SecBuffer outb = { sizeof c_tok, SECBUFFER_TOKEN, c_tok };
        SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
        st = InitializeSecurityContextW(&ccred, &cctx, (WCHAR *)L"h14f.local",
                                        ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION,
                                        0, SECURITY_NATIVE_DREP, &ind, 0, &cctx, &outd, &attr, &ttl);
        CHECK(st == SEC_I_CONTINUE_NEEDED && outb.cbBuffer > 20, "cli extra [TOK,ALPN,EMPTY]: st=%#lx out=%lu",
              (unsigned long)st, (unsigned long)outb.cbBuffer);
        CHECK(inb[1].BufferType == SECBUFFER_APPLICATION_PROTOCOLS && inb[1].cbBuffer == alpn_len,
              "cli extra clobbered ALPN slot 1: type=%lu cb=%lu", (unsigned long)inb[1].BufferType, (unsigned long)inb[1].cbBuffer);
        CHECK(inb[2].BufferType == SECBUFFER_EXTRA && inb[2].cbBuffer == 9,
              "cli extra expected slot 2 EXTRA(9): type=%lu cb=%lu", (unsigned long)inb[2].BufferType, (unsigned long)inb[2].cbBuffer);
        clen2 = outb.cbBuffer;
    }

    /* 1d-i: AcceptSecurityContext (subsequent) SECBUFFER_MISSING with reversed [EMPTY, TOKEN] */
    {
        ULONG rec1_len = 5u + (((ULONG)c_tok[3] << 8) | (ULONG)c_tok[4]);
        ULONG cut = rec1_len > 6 ? rec1_len - 6 : 2;
        ULONG want_miss = rec1_len - cut;
        SecBuffer inb[2] = {
            { 0, SECBUFFER_EMPTY, NULL },
            { cut, SECBUFFER_TOKEN, c_tok }
        };
        SecBufferDesc ind = { SECBUFFER_VERSION, 2, inb };
        SecBuffer outb = { sizeof scratch, SECBUFFER_TOKEN, scratch };
        SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
        st = AcceptSecurityContext(&scred, &sctx, &ind, ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM,
                                   SECURITY_NATIVE_DREP, &sctx, &outd, &attr, &ttl);
        CHECK(st == SEC_E_INCOMPLETE_MESSAGE, "srv sub missing [EMPTY,TOK]: st=%#lx", (unsigned long)st);
        CHECK(inb[0].BufferType == SECBUFFER_MISSING && inb[0].cbBuffer == want_miss,
              "srv sub missing expected slot 0 MISSING(%lu): type=%lu cb=%lu",
              (unsigned long)want_miss, (unsigned long)inb[0].BufferType, (unsigned long)inb[0].cbBuffer);
        CHECK(inb[1].BufferType == SECBUFFER_TOKEN && inb[1].cbBuffer == cut,
              "srv sub missing clobbered TOKEN slot 1: type=%lu cb=%lu", (unsigned long)inb[1].BufferType, (unsigned long)inb[1].cbBuffer);
    }

    /* 1d-ii: AcceptSecurityContext (subsequent) SECBUFFER_EXTRA with reversed [EMPTY, TOKEN] */
    memcpy(with_extra, c_tok, clen2);
    memset(with_extra + clen2, 0xCC, 11);
    ULONG slen2 = 0;
    {
        SecBuffer inb[2] = {
            { 0, SECBUFFER_EMPTY, NULL },
            { clen2 + 11, SECBUFFER_TOKEN, with_extra }
        };
        SecBufferDesc ind = { SECBUFFER_VERSION, 2, inb };
        SecBuffer outb = { sizeof s_tok, SECBUFFER_TOKEN, s_tok };
        SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
        st = AcceptSecurityContext(&scred, &sctx, &ind, ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM,
                                   SECURITY_NATIVE_DREP, &sctx, &outd, &attr, &ttl);
        CHECK(st == SEC_E_OK && outb.cbBuffer > 0, "srv sub extra [EMPTY,TOK]: st=%#lx out=%lu",
              (unsigned long)st, (unsigned long)outb.cbBuffer);
        CHECK(inb[0].BufferType == SECBUFFER_EXTRA && inb[0].cbBuffer == 11,
              "srv sub extra expected slot 0 EXTRA(11): type=%lu cb=%lu", (unsigned long)inb[0].BufferType, (unsigned long)inb[0].cbBuffer);
        CHECK(inb[1].BufferType == SECBUFFER_TOKEN && inb[1].cbBuffer == clen2 + 11,
              "srv sub extra clobbered TOKEN slot 1: type=%lu cb=%lu", (unsigned long)inb[1].BufferType, (unsigned long)inb[1].cbBuffer);
        slen2 = outb.cbBuffer;
    }

    /* 1e: Finish client handshake with reversed [EMPTY, TOKEN] + extra, and query remote cert */
    memcpy(with_extra, s_tok, slen2);
    memset(with_extra + slen2, 0xDD, 4);
    {
        SecBuffer inb[2] = {
            { 0, SECBUFFER_EMPTY, NULL },
            { slen2 + 4, SECBUFFER_TOKEN, with_extra }
        };
        SecBufferDesc ind = { SECBUFFER_VERSION, 2, inb };
        SecBuffer outb = { sizeof scratch, SECBUFFER_TOKEN, scratch };
        SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
        st = InitializeSecurityContextW(&ccred, &cctx, (WCHAR *)L"h14f.local",
                                        ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION,
                                        0, SECURITY_NATIVE_DREP, &ind, 0, &cctx, &outd, &attr, &ttl);
        CHECK(st == SEC_E_OK, "cli finish [EMPTY,TOK]: st=%#lx", (unsigned long)st);
        CHECK(inb[0].BufferType == SECBUFFER_EXTRA && inb[0].cbBuffer == 4,
              "cli finish expected slot 0 EXTRA(4): type=%lu cb=%lu", (unsigned long)inb[0].BufferType, (unsigned long)inb[0].cbBuffer);
        CHECK(inb[1].BufferType == SECBUFFER_TOKEN && inb[1].cbBuffer == slen2 + 4,
              "cli finish clobbered TOKEN slot 1: type=%lu cb=%lu", (unsigned long)inb[1].BufferType, (unsigned long)inb[1].cbBuffer);
    }

    PCCERT_CONTEXT rcert = NULL;
    st = QueryContextAttributesW(&cctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &rcert);
    CHECK(st == SEC_E_OK && rcert != NULL, "SECPKG_ATTR_REMOTE_CERT_CONTEXT: st=%#lx rcert=%p", (unsigned long)st, (void *)rcert);
    if (rcert) CertFreeCertificateContext(rcert);

    DeleteSecurityContext(&cctx);
    DeleteSecurityContext(&sctx);
    FreeCredentialsHandle(&ccred);
    FreeCredentialsHandle(&scred);
    CertFreeCertificateContext(cert);
}

/* ------------------------------------------------------------------ H14F-14 */

static void test_h14f14_sspi_probes(void)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc != NULL && ro != NULL, "VirtualAlloc failed");
    if (!noacc || !ro) return;

    PSecPkgInfoW piw = NULL;
    PSecPkgInfoA pia = NULL;
    ULONG cnt = 0;

    /* QuerySecurityPackageInfoW probes */
    CHECK(QuerySecurityPackageInfoW((WCHAR *)noacc, &piw) == SEC_E_INVALID_PARAMETER, "QSPW bad name");
    CHECK(QuerySecurityPackageInfoW((WCHAR *)L"Schannel", (PSecPkgInfoW *)noacc) == SEC_E_INVALID_PARAMETER, "QSPW noaccess info");
    CHECK(QuerySecurityPackageInfoW((WCHAR *)L"Schannel", (PSecPkgInfoW *)ro) == SEC_E_INVALID_PARAMETER, "QSPW readonly info");
    CHECK(QuerySecurityPackageInfoW(NULL, &piw) == SEC_E_SECPKG_NOT_FOUND, "QSPW NULL name");
    WCHAR long_name[300];
    for (int i = 0; i < 299; i++) long_name[i] = L'X';
    long_name[299] = 0;
    CHECK(QuerySecurityPackageInfoW(long_name, &piw) == SEC_E_SECPKG_NOT_FOUND, "QSPW long unknown name");
    CHECK(QuerySecurityPackageInfoW((WCHAR *)L"Schannel", &piw) == SEC_E_OK && piw != NULL, "QSPW valid");
    if (piw) CHECK(FreeContextBuffer(piw) == SEC_E_OK, "FreeContextBuffer piw");

    /* QuerySecurityPackageInfoA probes */
    CHECK(QuerySecurityPackageInfoA((char *)noacc, &pia) == SEC_E_INVALID_PARAMETER, "QSPA bad name");
    CHECK(QuerySecurityPackageInfoA((char *)"Schannel", (PSecPkgInfoA *)noacc) == SEC_E_INVALID_PARAMETER, "QSPA noaccess info");
    CHECK(QuerySecurityPackageInfoA((char *)"Schannel", (PSecPkgInfoA *)ro) == SEC_E_INVALID_PARAMETER, "QSPA readonly info");
    CHECK(QuerySecurityPackageInfoA(NULL, &pia) == SEC_E_SECPKG_NOT_FOUND, "QSPA NULL name");
    char long_a[300];
    memset(long_a, 'Y', 299);
    long_a[299] = 0;
    CHECK(QuerySecurityPackageInfoA(long_a, &pia) == SEC_E_SECPKG_NOT_FOUND, "QSPA long unknown name");
    CHECK(QuerySecurityPackageInfoA((char *)"Schannel", &pia) == SEC_E_OK && pia != NULL, "QSPA valid");
    if (pia) CHECK(FreeContextBuffer(pia) == SEC_E_OK, "FreeContextBuffer pia");

    /* EnumerateSecurityPackagesW probes */
    piw = NULL;
    CHECK(EnumerateSecurityPackagesW((ULONG *)noacc, &piw) == SEC_E_INVALID_PARAMETER && piw == NULL, "ESPW noaccess n");
    CHECK(EnumerateSecurityPackagesW((ULONG *)ro, &piw) == SEC_E_INVALID_PARAMETER && piw == NULL, "ESPW readonly n");
    CHECK(EnumerateSecurityPackagesW(&cnt, (PSecPkgInfoW *)noacc) == SEC_E_INVALID_PARAMETER, "ESPW noaccess info");
    CHECK(EnumerateSecurityPackagesW(&cnt, (PSecPkgInfoW *)ro) == SEC_E_INVALID_PARAMETER, "ESPW readonly info");
    CHECK(EnumerateSecurityPackagesW(&cnt, &piw) == SEC_E_OK && cnt >= 4 && piw != NULL, "ESPW valid: cnt=%lu", (unsigned long)cnt);
    if (piw) CHECK(FreeContextBuffer(piw) == SEC_E_OK, "FreeContextBuffer ESPW");

    /* EnumerateSecurityPackagesA probes */
    pia = NULL; cnt = 0;
    CHECK(EnumerateSecurityPackagesA((ULONG *)noacc, &pia) == SEC_E_INVALID_PARAMETER && pia == NULL, "ESPA noaccess n");
    CHECK(EnumerateSecurityPackagesA((ULONG *)ro, &pia) == SEC_E_INVALID_PARAMETER && pia == NULL, "ESPA readonly n");
    CHECK(EnumerateSecurityPackagesA(&cnt, (PSecPkgInfoA *)noacc) == SEC_E_INVALID_PARAMETER, "ESPA noaccess info");
    CHECK(EnumerateSecurityPackagesA(&cnt, (PSecPkgInfoA *)ro) == SEC_E_INVALID_PARAMETER, "ESPA readonly info");
    CHECK(EnumerateSecurityPackagesA(&cnt, &pia) == SEC_E_OK && cnt >= 4 && pia != NULL, "ESPA valid: cnt=%lu", (unsigned long)cnt);
    if (pia) CHECK(FreeContextBuffer(pia) == SEC_E_OK, "FreeContextBuffer ESPA");

    /* AcquireCredentialsHandleW/A unprobed package string */
    CredHandle ch = { 0, 0 };
    TimeStamp ts;
    CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)noacc, SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &ch, &ts) == SEC_E_INVALID_PARAMETER,
          "ACHW bad package");
    CHECK(AcquireCredentialsHandleA(NULL, (char *)noacc, SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &ch, &ts) == SEC_E_INVALID_PARAMETER,
          "ACHA bad package");

    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ H14F-13 */

typedef int (WINAPI *h14f_copy2_cb_t)(const void *msg, void *ctx);
typedef struct {
    DWORD dwSize;
    DWORD dwCopyFlags;
    BOOL *pfCancel;
    h14f_copy2_cb_t pProgressRoutine;
    void *pvCallbackContext;
} H14F_COPYFILE2_PARAMS;
typedef HRESULT (WINAPI *pfn_CopyFile2_t)(PCWSTR, PCWSTR, H14F_COPYFILE2_PARAMS *);

typedef struct {
    BOOL *cancel_page;
    int calls;
} MidFlipCtx;

static DWORD WINAPI copy_ex_midflip_cb(
    LARGE_INTEGER total, LARGE_INTEGER done, LARGE_INTEGER ssize, LARGE_INTEGER sdone,
    DWORD stream, DWORD reason, HANDLE src, HANDLE dst, LPVOID data)
{
    (void)total; (void)done; (void)ssize; (void)sdone; (void)stream; (void)src; (void)dst;
    MidFlipCtx *c = (MidFlipCtx *)data;
    c->calls++;
    if (reason == CALLBACK_STREAM_SWITCH && c->cancel_page) {
        DWORD old = 0;
        VirtualProtect(c->cancel_page, 4096, PAGE_NOACCESS, &old);
    }
    return PROGRESS_CONTINUE;
}

static int WINAPI copy2_midflip_cb(const void *msg, void *data)
{
    const DWORD type = *(const DWORD *)msg;
    MidFlipCtx *c = (MidFlipCtx *)data;
    c->calls++;
    if (type == 3 /* COPYFILE2_CALLBACK_STREAM_STARTED */ && c->cancel_page) {
        DWORD old = 0;
        VirtualProtect(c->cancel_page, 4096, PAGE_NOACCESS, &old);
    }
    return 0 /* COPYFILE2_PROGRESS_CONTINUE */;
}

static DWORD WINAPI copy_ex_ok_cb(
    LARGE_INTEGER total, LARGE_INTEGER done, LARGE_INTEGER ssize, LARGE_INTEGER sdone,
    DWORD stream, DWORD reason, HANDLE src, HANDLE dst, LPVOID data)
{
    (void)total; (void)done; (void)ssize; (void)sdone; (void)stream; (void)reason; (void)src; (void)dst;
    (*(int *)data)++;
    return PROGRESS_CONTINUE;
}

static void test_h14f13_copyfile_guards(void)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    BYTE *nx_buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BOOL *cancel_pg = (BOOL *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(noacc && nx_buf && cancel_pg, "VirtualAlloc for CopyFile guards failed");
    if (!noacc || !nx_buf || !cancel_pg) return;
    nx_buf[0] = 0xC3; /* ret in NX memory */

    WCHAR tmpdir[MAX_PATH], src_w[MAX_PATH], dst_w[MAX_PATH], dst_keep_w[MAX_PATH];
    char src_a[MAX_PATH], dst_a[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tlen > 0 && tlen < MAX_PATH - 40, "GetTempPathW");
    DWORD pid = GetCurrentProcessId();
    swprintf(src_w, MAX_PATH, L"%sh14f_src_%lu.bin", tmpdir, (unsigned long)pid);
    swprintf(dst_w, MAX_PATH, L"%sh14f_dst_%lu.bin", tmpdir, (unsigned long)pid);
    swprintf(dst_keep_w, MAX_PATH, L"%sh14f_keep_%lu.bin", tmpdir, (unsigned long)pid);
    WideCharToMultiByte(CP_ACP, 0, src_w, -1, src_a, MAX_PATH, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, dst_w, -1, dst_a, MAX_PATH, NULL, NULL);

    HANDLE hf = CreateFileW(src_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create src");
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE data[8192];
        memset(data, 0x5A, sizeof data);
        DWORD wr = 0;
        WriteFile(hf, data, sizeof data, &wr, NULL);
        CloseHandle(hf);
    }
    /* Sentinel existing destination that must NOT be clobbered when callback/cancel is rejected upfront */
    hf = CreateFileW(dst_keep_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "KEEP", 4, &wr, NULL);
        CloseHandle(hf);
    }
    DeleteFileW(dst_w);

    /* 3a: CopyFileExW/A with NX and PAGE_NOACCESS callbacks */
    SetLastError(0);
    CHECK(!CopyFileExW(src_w, dst_keep_w, (LPPROGRESS_ROUTINE)nx_buf, NULL, NULL, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CopyFileExW NX cb: gle=%lu", (unsigned long)GetLastError());
    /* Existing dst_keep_w must still be 4 bytes ("KEEP") */
    WIN32_FILE_ATTRIBUTE_DATA fad;
    CHECK(GetFileAttributesExW(dst_keep_w, GetFileExInfoStandard, &fad) && fad.nFileSizeLow == 4,
          "CopyFileExW NX cb clobbered existing dst");

    SetLastError(0);
    CHECK(!CopyFileExA(src_a, dst_a, (LPPROGRESS_ROUTINE)noacc, NULL, NULL, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CopyFileExA noaccess cb: gle=%lu", (unsigned long)GetLastError());
    CHECK(GetFileAttributesW(dst_w) == INVALID_FILE_ATTRIBUTES, "CopyFileExA noaccess cb created dst");

    /* 3b: CopyFileExW with PAGE_NOACCESS pbCancel upfront */
    SetLastError(0);
    CHECK(!CopyFileExW(src_w, dst_keep_w, NULL, NULL, (BOOL *)noacc, 0) &&
          GetLastError() == ERROR_NOACCESS,
          "CopyFileExW noaccess cancel: gle=%lu", (unsigned long)GetLastError());
    CHECK(GetFileAttributesExW(dst_keep_w, GetFileExInfoStandard, &fad) && fad.nFileSizeLow == 4,
          "CopyFileExW noaccess cancel clobbered existing dst");

    /* 3c: CopyFileExW with pbCancel flipped to PAGE_NOACCESS mid-copy */
    *cancel_pg = FALSE;
    MidFlipCtx mctx = { cancel_pg, 0 };
    SetLastError(0);
    CHECK(!CopyFileExW(src_w, dst_w, copy_ex_midflip_cb, &mctx, cancel_pg, 0) &&
          GetLastError() == ERROR_NOACCESS && mctx.calls == 1,
          "CopyFileExW midflip cancel: gle=%lu calls=%d", (unsigned long)GetLastError(), mctx.calls);
    CHECK(GetFileAttributesW(dst_w) == INVALID_FILE_ATTRIBUTES, "CopyFileExW midflip left partial dst");

    DWORD oldp = 0;
    VirtualProtect(cancel_pg, 4096, PAGE_READWRITE, &oldp);

    /* 3d: CopyFile2 guards */
    pfn_CopyFile2_t pCopyFile2 = (pfn_CopyFile2_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CopyFile2");
    CHECK(pCopyFile2 != NULL, "CopyFile2 resolved");
    if (pCopyFile2) {
        H14F_COPYFILE2_PARAMS ep;
        memset(&ep, 0, sizeof ep);
        ep.dwSize = sizeof ep;
        ep.pProgressRoutine = (h14f_copy2_cb_t)nx_buf;
        HRESULT hr = pCopyFile2(src_w, dst_w, &ep);
        CHECK(hr == (HRESULT)0x80070057u, "CopyFile2 NX cb: hr=%#lx", (unsigned long)hr);
        CHECK(GetFileAttributesW(dst_w) == INVALID_FILE_ATTRIBUTES, "CopyFile2 NX cb created dst");

        ep.pProgressRoutine = (h14f_copy2_cb_t)noacc;
        hr = pCopyFile2(src_w, dst_w, &ep);
        CHECK(hr == (HRESULT)0x80070057u, "CopyFile2 noaccess cb: hr=%#lx", (unsigned long)hr);

        hr = pCopyFile2(src_w, dst_w, (H14F_COPYFILE2_PARAMS *)noacc);
        CHECK(hr == (HRESULT)0x800703E6u, "CopyFile2 noaccess ep: hr=%#lx", (unsigned long)hr);

        ep.pProgressRoutine = NULL;
        ep.pfCancel = (BOOL *)noacc;
        hr = pCopyFile2(src_w, dst_w, &ep);
        CHECK(hr == (HRESULT)0x800703E6u, "CopyFile2 noaccess cancel: hr=%#lx", (unsigned long)hr);

        /* Mid-copy cancel page flip to PAGE_NOACCESS in CopyFile2 */
        *cancel_pg = FALSE;
        mctx.calls = 0;
        ep.pfCancel = cancel_pg;
        ep.pProgressRoutine = copy2_midflip_cb;
        ep.pvCallbackContext = &mctx;
        hr = pCopyFile2(src_w, dst_w, &ep);
        CHECK(hr == (HRESULT)0x800703E6u && mctx.calls >= 1, "CopyFile2 midflip cancel: hr=%#lx calls=%d",
              (unsigned long)hr, mctx.calls);
        CHECK(GetFileAttributesW(dst_w) == INVALID_FILE_ATTRIBUTES, "CopyFile2 midflip left partial dst");

        VirtualProtect(cancel_pg, 4096, PAGE_READWRITE, &oldp);
    }

    /* 3e: Normal CopyFileExW with valid callback & cancel still works */
    *cancel_pg = FALSE;
    int ok_calls = 0;
    CHECK(CopyFileExW(src_w, dst_w, copy_ex_ok_cb, &ok_calls, cancel_pg, 0) && ok_calls >= 2,
          "CopyFileExW valid: gle=%lu calls=%d", (unsigned long)GetLastError(), ok_calls);
    CHECK(GetFileAttributesExW(dst_w, GetFileExInfoStandard, &fad) && fad.nFileSizeLow == 8192,
          "CopyFileExW valid dst size");

    *cancel_pg = TRUE;
    DeleteFileW(dst_w);
    SetLastError(0);
    CHECK(!CopyFileExW(src_w, dst_w, NULL, NULL, cancel_pg, 0) && GetLastError() == ERROR_REQUEST_ABORTED,
          "CopyFileExW valid cancel=TRUE: gle=%lu", (unsigned long)GetLastError());

    DeleteFileW(src_w);
    DeleteFileW(dst_w);
    DeleteFileW(dst_keep_w);
    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(nx_buf, 0, MEM_RELEASE);
    VirtualFree(cancel_pg, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : "all";
    if (!strcmp(only, "all") || !strcmp(only, "h14f3")) test_h14f3_secbuffer_scan();
    if (!strcmp(only, "all") || !strcmp(only, "h14f14")) test_h14f14_sspi_probes();
    if (!strcmp(only, "all") || !strcmp(only, "h14f13")) test_h14f13_copyfile_guards();

    if (g_fail) {
        printf("TEST_H14F_SCHAN_1440 FAILED (%d/%d)\n", g_fail, g_checks);
        return 1;
    }
    printf("TEST_H14F_SCHAN_1440 OK (%d checks)\n", g_checks);
    return 0;
}
