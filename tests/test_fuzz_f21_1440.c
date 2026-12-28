/*
 * test_fuzz_f21_1440.c: Dual-arch regression tests for Pass-1 Wave F21 Win11 26100 parity (Bugs #83-#87):
 *   #83 src/schannel.cpp       : SCH_CREDENTIALS v5 TLS_PARAMETERS::rgstrAlpnIds (no unconditional ClientHello ALPN;
 *                                caller SECBUFFER_APPLICATION_PROTOCOLS emits ALPN + scopes per-ALPN TLS_PARAMETERS)
 *   #84 src/schannel.cpp       : SetContextAttributes / QueryContextAttributes / SetCredentialsAttributes validation
 *                                (0x6B KEYING_MATERIAL, 0x1C unsupported on TLS; 0x22 DTLS_MTU on DTLS only;
 *                                 KDC_PROXY_SETTINGS=3 Kerberos/Negotiate-only; CERT=4 Schannel-only)
 *   #85 src/schannel.cpp       : NTLM Type 1 VERSION (<40B) & OEM_DOMAIN/WORKSTATION_SUPPLIED bounds + Type 2 sibling
 *   #86 src/credui.cpp         : SspiUnmarshalCredUIContext StructureType validation (CREDUIWIN_STRUCTURE_TYPE_SSPIPFC /
 *                                SSPIPFC_STRUCTURE_TYPE_CREDUI_CONTEXT) + full update/get round-trip
 *   #87 src/eat_grouped_sat.cpp: CredBackupCredentials SeBackupPrivilege check precedes empty-path (GLE=5 vs 87) +
 *                                safe NULL-path (GLE=87) + privileged backup/restore round-trip
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincred.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static void wr16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

typedef struct { ULONG_PTR dwLower, dwUpper; } F21_SECH;
typedef struct { ULONG cbBuffer, BufferType; void *pvBuffer; } F21_SECBUF;
typedef struct { ULONG ulVersion, cBuffers; F21_SECBUF *pBuffers; } F21_SECBD;
typedef struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } F21_USTR;
typedef struct {
    DWORD cAlpnIds;
    const F21_USTR *rgstrAlpnIds;
    DWORD grbitDisabledProtocols;
    DWORD cDisabledCrypto;
    const void *pDisabledCrypto;
    DWORD dwFlags;
} F21_TLS_PARAMS;
typedef struct {
    DWORD dwVersion, dwCredFormat, cCreds;
    const void *paCred, *hRootStore;
    DWORD cMappers;
    const void *aphMappers;
    DWORD dwSessionLifespan, dwFlags, cTlsParameters;
    const F21_TLS_PARAMS *pTlsParameters;
} F21_SCH_CRED5;
typedef struct { ULONG dwVersion; void *fn[29]; } F21_SFT;

typedef struct {
    ULONG  ByteArrayOffset;
    USHORT ByteArrayLength;
} F21_BYTE_VEC;
typedef struct {
    ULONG  CredUIContextArrayOffset;
    USHORT CredUIContextCount;
} F21_CUI_VEC;
typedef struct {
    GUID   StructureType;
    USHORT cbHeaderLength;
    LUID   LogonId;
    GUID   MarshaledDataType;
    ULONG  MarshaledDataOffset;
    USHORT MarshaledDataLength;
} F21_MARSH_CTX;
typedef struct {
    USHORT    cbHeaderLength;
    HANDLE    CredUIContextHandle;
    PVOID     UIInfo;
    ULONG     dwAuthError;
    PVOID     pInputAuthIdentity;
    F21_USTR *TargetName;
} F21_CREDUI_CTX;

static int buf_contains_alpn(const BYTE *b, ULONG cb, const char *tok)
{
    size_t n = strlen(tok);
    for (ULONG i = 0; i + 1 + n <= cb; i++) {
        if (b[i] == (BYTE)n && memcmp(b + i + 1, tok, n) == 0)
            return 1;
    }
    return 0;
}

static void test_bug83_84_schannel(void)
{
    HMODULE hSec = LoadLibraryA("secur32.dll");
    HMODULE hSspi = LoadLibraryA("sspicli.dll");
    CHECK(hSec != NULL && hSspi != NULL, "load secur32/sspicli");
    if (!hSec || !hSspi) return;

    typedef LONG (WINAPI *acq_w_t)(const WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *, F21_SECH *, int64_t *);
    typedef LONG (WINAPI *free_c_t)(F21_SECH *);
    typedef LONG (WINAPI *isc_w_t)(F21_SECH *, F21_SECH *, const WCHAR *, ULONG, ULONG, ULONG, F21_SECBD *, ULONG, F21_SECH *, F21_SECBD *, ULONG *, int64_t *);
    typedef LONG (WINAPI *del_c_t)(F21_SECH *);
    typedef LONG (WINAPI *fcb_t)(void *);
    typedef LONG (WINAPI *sca_t)(F21_SECH *, ULONG, void *, ULONG);
    typedef LONG (WINAPI *qca_t)(F21_SECH *, ULONG, void *);
    typedef F21_SFT *(WINAPI *isi_t)(void);

    acq_w_t  pAcqW    = (acq_w_t)(void *)GetProcAddress(hSec, "AcquireCredentialsHandleW");
    free_c_t pFreeC   = (free_c_t)(void *)GetProcAddress(hSec, "FreeCredentialsHandle");
    isc_w_t  pIscW    = (isc_w_t)(void *)GetProcAddress(hSec, "InitializeSecurityContextW");
    del_c_t  pDelC    = (del_c_t)(void *)GetProcAddress(hSec, "DeleteSecurityContext");
    fcb_t    pFcb     = (fcb_t)(void *)GetProcAddress(hSec, "FreeContextBuffer");
    sca_t    pSetCtxW = (sca_t)(void *)GetProcAddress(hSec, "SetContextAttributesW");
    sca_t    pSetCtxA = (sca_t)(void *)GetProcAddress(hSec, "SetContextAttributesA");
    qca_t    pQryCtxW = (qca_t)(void *)GetProcAddress(hSec, "QueryContextAttributesW");
    qca_t    pQryCtxA = (qca_t)(void *)GetProcAddress(hSec, "QueryContextAttributesA");
    sca_t    pSetCrW  = (sca_t)(void *)GetProcAddress(hSspi, "SetCredentialsAttributesW");
    sca_t    pSetCrA  = (sca_t)(void *)GetProcAddress(hSspi, "SetCredentialsAttributesA");
    isi_t    pIsiW    = (isi_t)(void *)GetProcAddress(hSec, "InitSecurityInterfaceW");
    CHECK(pAcqW && pFreeC && pIscW && pDelC && pFcb && pSetCtxW && pSetCtxA && pQryCtxW && pQryCtxA && pSetCrW && pSetCrA && pIsiW,
          "secur32/sspicli exports resolved");
    if (!pAcqW || !pFreeC || !pIscW || !pDelC || !pFcb || !pSetCtxW || !pSetCtxA || !pQryCtxW || !pQryCtxA || !pSetCrW || !pSetCrA) return;

    /* #83: SCH_CREDENTIALS v5 with rgstrAlpnIds must NOT emit ALPN when pInput=NULL */
    WCHAR w_h2[] = L"h2", w_h1[] = L"http/1.1";
    F21_USTR alpn0 = { 4, 6, w_h2 };
    F21_USTR alpn1 = { 16, 18, w_h1 };
    F21_TLS_PARAMS tps[2];
    memset(tps, 0, sizeof tps);
    tps[0].cAlpnIds = 1; tps[0].rgstrAlpnIds = &alpn0; tps[0].grbitDisabledProtocols = 0x00000800u; /* disable TLS 1.2 for h2 */
    tps[1].cAlpnIds = 1; tps[1].rgstrAlpnIds = &alpn1; tps[1].grbitDisabledProtocols = 0x00002000u; /* disable TLS 1.3 for http/1.1 */

    F21_SCH_CRED5 sc5;
    memset(&sc5, 0, sizeof sc5);
    sc5.dwVersion = 5;
    sc5.cTlsParameters = 2;
    sc5.pTlsParameters = tps;

    F21_SECH cred = {0}, ctx = {0};
    LONG st = pAcqW(NULL, L"Microsoft Unified Security Protocol Provider", 2, NULL, &sc5, NULL, NULL, &cred, NULL);
    CHECK(st == 0, "#83 AcquireCredentialsHandleW v5 st=0x%lx", (unsigned long)st);
    if (st != 0) return;

    F21_SECBUF ob = { 0, 2, NULL };
    F21_SECBD od = { 0, 1, &ob };
    ULONG attr = 0;
    st = pIscW(&cred, NULL, L"alpn.f21.test", 0x100u | 0x80000u, 0, 0x10, NULL, 0, &ctx, &od, &attr, NULL);
    CHECK(st == 0x00090312 && ob.pvBuffer && ob.cbBuffer > 40, "#83 ISC pInput=NULL st=0x%lx len=%lu", (unsigned long)st, (unsigned long)ob.cbBuffer);
    if (ob.pvBuffer) {
        int h2 = buf_contains_alpn((const BYTE *)ob.pvBuffer, ob.cbBuffer, "h2");
        int h1 = buf_contains_alpn((const BYTE *)ob.pvBuffer, ob.cbBuffer, "http/1.1");
        CHECK(!h2 && !h1, "#83 pInput=NULL omits rgstrAlpnIds from ClientHello (h2=%d h1=%d)", h2, h1);
        pFcb(ob.pvBuffer);
    }

    /* #83 positive contract: explicit SECBUFFER_APPLICATION_PROTOCOLS emits ALPN in ClientHello */
    {
        BYTE abuf[32];
        memset(abuf, 0, sizeof abuf);
        wr32(abuf + 0, 18); /* ProtocolListsSize */
        wr32(abuf + 4, 2);  /* SecApplicationProtocolNegotiationExt_ALPN */
        wr16(abuf + 8, 12); /* ProtocolListSize */
        abuf[10] = 2; memcpy(abuf + 11, "h2", 2);
        abuf[13] = 8; memcpy(abuf + 14, "http/1.1", 8);
        F21_SECBUF ib = { 22, 18 /* SECBUFFER_APPLICATION_PROTOCOLS */, abuf };
        F21_SECBD id = { 0, 1, &ib };
        F21_SECBUF ob2 = { 0, 2, NULL };
        F21_SECBD od2 = { 0, 1, &ob2 };
        F21_SECH ctx2 = {0};
        ULONG a2 = 0;
        LONG st2 = pIscW(&cred, NULL, L"alpn.f21.test", 0x100u | 0x80000u, 0, 0x10, &id, 0, &ctx2, &od2, &a2, NULL);
        int h2 = 0, h1 = 0;
        if (st2 == 0x00090312 && ob2.pvBuffer) {
            h2 = buf_contains_alpn((const BYTE *)ob2.pvBuffer, ob2.cbBuffer, "h2");
            h1 = buf_contains_alpn((const BYTE *)ob2.pvBuffer, ob2.cbBuffer, "http/1.1");
            pFcb(ob2.pvBuffer);
        }
        CHECK(st2 == 0x00090312 && h2 && h1, "#83 explicit SECBUFFER_APPLICATION_PROTOCOLS emits h2=%d h1=%d", h2, h1);
        if (ctx2.dwLower || ctx2.dwUpper) pDelC(&ctx2);
    }

    /* #84: TLS context rejects 0x6B (KEYING_MATERIAL), 0x1C, and 0x22 (DTLS_MTU) */
    WORD mtu = 1350, got_mtu = 0;
    CHECK(pSetCtxW(&ctx, 0x6Bu, &mtu, sizeof mtu) == (LONG)0x80090302, "#84 SetContextAttributesW(0x6B) on TLS -> UNSUPPORTED");
    CHECK(pSetCtxA(&ctx, 0x6Bu, &mtu, sizeof mtu) == (LONG)0x80090302, "#84 SetContextAttributesA(0x6B) on TLS -> UNSUPPORTED");
    CHECK(pQryCtxW(&ctx, 0x6Bu, &got_mtu) == (LONG)0x80090301 && got_mtu == 0, "#84 QueryContextAttributesW(0x6B) pre-hs -> INVALID_HANDLE");
    CHECK(pQryCtxA(&ctx, 0x6Bu, &got_mtu) == (LONG)0x80090301, "#84 QueryContextAttributesA(0x6B) pre-hs -> INVALID_HANDLE");
    CHECK(pSetCtxW(&ctx, 0x22u, &mtu, sizeof mtu) == (LONG)0x80090302, "#84 SetContextAttributesW(DTLS_MTU=0x22) on TLS -> UNSUPPORTED");
    CHECK(pQryCtxW(&ctx, 0x22u, &got_mtu) == (LONG)0x80090304, "#84 QueryContextAttributesW(DTLS_MTU=0x22) on TLS -> INTERNAL_ERROR");
    const WCHAR *tw = L"tgt.f21.test";
    const char  *ta = "tgt.f21.test";
    CHECK(pSetCtxW(&ctx, 0x1Cu, (void *)&tw, sizeof tw) == (LONG)0x80090302, "#84 SetContextAttributesW(0x1C) -> UNSUPPORTED");
    CHECK(pSetCtxA(&ctx, 0x1Cu, (void *)&ta, sizeof ta) == (LONG)0x80090302, "#84 SetContextAttributesA(0x1C) -> UNSUPPORTED");
    BYTE ap[264]; memset(ap, 0, sizeof ap); ap[8] = 2; ap[9] = 'h'; ap[10] = '2';
    CHECK(pSetCtxW(&ctx, 0x23u, ap, sizeof ap) == 0, "#84 SetContextAttributesW(APPLICATION_PROTOCOL) on TLS -> OK");

    /* #84: SetCredentialsAttributesW/A KDC_PROXY_SETTINGS (3) rejected on Schannel/NTLM, accepted on Kerberos/Negotiate */
    BYTE kdc[32];
    memset(kdc, 0, sizeof kdc);
    wr16(kdc + 8, 16); wr16(kdc + 10, 8);
    memcpy(kdc + 16, L"kdc1", 8);
    CHECK(pSetCrW(&cred, 3, kdc, sizeof kdc) == (LONG)0x80090302, "#84 SetCredentialsAttributesW(KDC=3) on Schannel -> UNSUPPORTED");
    CHECK(pSetCrA(&cred, 3, kdc, sizeof kdc) == (LONG)0x80090302, "#84 SetCredentialsAttributesA(KDC=3) on Schannel -> UNSUPPORTED");
    F21_SECH badh = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
    CHECK(pSetCrW(&badh, 3, kdc, sizeof kdc) == (LONG)0x80090301, "#84 SetCredentialsAttributesW invalid handle -> INVALID_HANDLE");

    F21_SECH kcred = {0}, ncred = {0}, ntcred = {0};
    if (pAcqW(NULL, L"Kerberos", 2, NULL, NULL, NULL, NULL, &kcred, NULL) == 0) {
        CHECK(pSetCrW(&kcred, 3, kdc, sizeof kdc) == 0, "#84 SetCredentialsAttributesW(KDC=3) on Kerberos -> OK");
        void *fake_cert = kdc;
        CHECK(pSetCrW(&kcred, 4, &fake_cert, sizeof fake_cert) == (LONG)0x80090302, "#84 SetCredentialsAttributesW(CERT=4) on Kerberos -> UNSUPPORTED");
        pFreeC(&kcred);
    }
    if (pAcqW(NULL, L"Negotiate", 2, NULL, NULL, NULL, NULL, &ncred, NULL) == 0) {
        CHECK(pSetCrW(&ncred, 3, kdc, sizeof kdc) == 0, "#84 SetCredentialsAttributesW(KDC=3) on Negotiate -> OK");
        pFreeC(&ncred);
    }
    if (pAcqW(NULL, L"NTLM", 2, NULL, NULL, NULL, NULL, &ntcred, NULL) == 0) {
        CHECK(pSetCrW(&ntcred, 3, kdc, sizeof kdc) == (LONG)0x80090302, "#84 SetCredentialsAttributesW(KDC=3) on NTLM -> UNSUPPORTED");
        pFreeC(&ntcred);
    }

    /* #84 positive contract: real DTLS context supports SECPKG_ATTR_DTLS_MTU (0x22 = 34) */
    {
        BYTE dtls4[80];
        memset(dtls4, 0, sizeof dtls4);
        wr32(dtls4, 4); /* SCHANNEL_CRED_VERSION */
        size_t ptr = sizeof(void *);
        size_t off_prot = 8 + ptr + ptr + 4 + (ptr == 8 ? 4 : 0) + ptr + 4 + (ptr == 8 ? 4 : 0) + ptr;
        wr32(dtls4 + off_prot, 0x00020000u /* SP_PROT_DTLS1_2_CLIENT */);
        F21_SECH dcred = {0}, dctx = {0};
        LONG dst = pAcqW(NULL, L"Microsoft Unified Security Protocol Provider", 2, NULL, dtls4, NULL, NULL, &dcred, NULL);
        CHECK(dst == 0, "#84 DTLS AcquireCredentialsHandleW st=0x%lx", (unsigned long)dst);
        if (dst == 0) {
            F21_SECBUF dob = { 0, 2, NULL }; F21_SECBD dod = { 0, 1, &dob };
            ULONG da = 0;
            LONG dist = pIscW(&dcred, NULL, L"dtls.f21.test", 0x100u | 0x400u, 0, 0x10, NULL, 0, &dctx, &dod, &da, NULL);
            CHECK(dist == 0x00090312, "#84 DTLS ISC st=0x%lx", (unsigned long)dist);
            if (dob.pvBuffer) pFcb(dob.pvBuffer);
            if (dist == 0x00090312) {
                WORD dmtu = 1380, dgot = 0, tiny = 100;
                CHECK(pSetCtxW(&dctx, 0x22u, &dmtu, sizeof dmtu) == 0, "#84 DTLS SetContextAttributesW(0x22=1380) -> OK");
                CHECK(pQryCtxW(&dctx, 0x22u, &dgot) == 0 && dgot == 1380, "#84 DTLS QueryContextAttributesW(0x22) == %u", (unsigned)dgot);
                CHECK(pSetCtxW(&dctx, 0x22u, &tiny, sizeof tiny) == (LONG)0x8009035D, "#84 DTLS MTU < 256 -> INVALID_PARAMETER");
                CHECK(pSetCtxW(&dctx, 0x23u, ap, sizeof ap) == (LONG)0x80090302, "#84 DTLS APPLICATION_PROTOCOL -> UNSUPPORTED");
                pDelC(&dctx);
            }
            pFreeC(&dcred);
        }
    }

    pDelC(&ctx);
    pFreeC(&cred);
}

static void test_bug85_ntlm(void)
{
    HMODULE hSec = LoadLibraryA("secur32.dll");
    if (!hSec) return;
    typedef LONG (WINAPI *acq_w_t)(const WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *, F21_SECH *, int64_t *);
    typedef LONG (WINAPI *free_c_t)(F21_SECH *);
    typedef LONG (WINAPI *isc_w_t)(F21_SECH *, F21_SECH *, const WCHAR *, ULONG, ULONG, ULONG, F21_SECBD *, ULONG, F21_SECH *, F21_SECBD *, ULONG *, int64_t *);
    typedef LONG (WINAPI *asc_t)(F21_SECH *, F21_SECH *, F21_SECBD *, ULONG, ULONG, F21_SECH *, F21_SECBD *, ULONG *, int64_t *);
    typedef LONG (WINAPI *del_c_t)(F21_SECH *);
    typedef LONG (WINAPI *fcb_t)(void *);
    typedef LONG (WINAPI *enc_t)(F21_SECH *, ULONG, F21_SECBD *, ULONG);
    typedef LONG (WINAPI *dec_t)(F21_SECH *, F21_SECBD *, ULONG, ULONG *);

    acq_w_t  pAcqW  = (acq_w_t)(void *)GetProcAddress(hSec, "AcquireCredentialsHandleW");
    free_c_t pFreeC = (free_c_t)(void *)GetProcAddress(hSec, "FreeCredentialsHandle");
    isc_w_t  pIscW  = (isc_w_t)(void *)GetProcAddress(hSec, "InitializeSecurityContextW");
    asc_t    pAsc   = (asc_t)(void *)GetProcAddress(hSec, "AcceptSecurityContext");
    del_c_t  pDelC  = (del_c_t)(void *)GetProcAddress(hSec, "DeleteSecurityContext");
    fcb_t    pFcb   = (fcb_t)(void *)GetProcAddress(hSec, "FreeContextBuffer");
    enc_t    pEnc   = (enc_t)(void *)GetProcAddress(hSec, "EncryptMessage");
    dec_t    pDec   = (dec_t)(void *)GetProcAddress(hSec, "DecryptMessage");

    F21_SECH scred = {0}, ccred = {0};
    CHECK(pAcqW(NULL, L"NTLM", 1, NULL, NULL, NULL, NULL, &scred, NULL) == 0, "#85 NTLM server cred");
    CHECK(pAcqW(NULL, L"NTLM", 2, NULL, NULL, NULL, NULL, &ccred, NULL) == 0, "#85 NTLM client cred");

    /* Exact #85 fuzz trigger: 35-byte Type 1 with NTLMSSP_NEGOTIATE_VERSION (0x02000000) -> SEC_E_INVALID_TOKEN */
    BYTE t1_trunc[40] = {
        'N','T','L','M','S','S','P',0, 1,0,0,0, 0x07,0x82,0x08,0xA2,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 10,0,0,0,0,0,0,15
    };
    {
        F21_SECBUF ib = { 35, 2, t1_trunc }, ob = { 0, 2, NULL };
        F21_SECBD id = { 0, 1, &ib }, od = { 0, 1, &ob };
        F21_SECH sctx = {0}; ULONG sa = 0;
        LONG st = pAsc(&scred, NULL, &id, 0x100u, 0x10, &sctx, &od, &sa, NULL);
        CHECK(st == (LONG)0x80090308, "#85 NTLM Type 1 VERSION 35B -> INVALID_TOKEN (0x%lx)", (unsigned long)st);
        if (ob.pvBuffer) pFcb(ob.pvBuffer);
        if (sctx.dwLower || sctx.dwUpper) pDelC(&sctx);
    }

    /* 32-byte Type 1 WITHOUT NTLMSSP_NEGOTIATE_VERSION -> SEC_I_CONTINUE_NEEDED */
    {
        BYTE t1_nov[32];
        memcpy(t1_nov, t1_trunc, 32);
        wr32(t1_nov + 12, 0xA0088207u); /* clear 0x02000000 */
        F21_SECBUF ib = { 32, 2, t1_nov }, ob = { 0, 2, NULL };
        F21_SECBD id = { 0, 1, &ib }, od = { 0, 1, &ob };
        F21_SECH sctx = {0}; ULONG sa = 0;
        LONG st = pAsc(&scred, NULL, &id, 0x100u, 0x10, &sctx, &od, &sa, NULL);
        CHECK(st == 0x00090312, "#85 NTLM Type 1 no-VERSION 32B -> CONTINUE_NEEDED (0x%lx)", (unsigned long)st);
        if (ob.pvBuffer) pFcb(ob.pvBuffer);
        if (sctx.dwLower || sctx.dwUpper) pDelC(&sctx);
    }

    /* 40-byte Type 1 with garbage DomainNameFields when OEM_DOMAIN_SUPPLIED (0x1000) is NOT set -> accepted (Win11 mut_ntlm_t1 s=2) */
    {
        BYTE t1_ign[40];
        memcpy(t1_ign, t1_trunc, 40);
        wr16(t1_ign + 16, 65280); wr16(t1_ign + 18, 127); wr32(t1_ign + 20, 0);
        F21_SECBUF ib = { 40, 2, t1_ign }, ob = { 0, 2, NULL };
        F21_SECBD id = { 0, 1, &ib }, od = { 0, 1, &ob };
        F21_SECH sctx = {0}; ULONG sa = 0;
        LONG st = pAsc(&scred, NULL, &id, 0x100u, 0x10, &sctx, &od, &sa, NULL);
        CHECK(st == 0x00090312, "#85 NTLM Type 1 ignores unset OEM_DOMAIN_SUPPLIED fields (0x%lx)", (unsigned long)st);
        if (ob.pvBuffer) pFcb(ob.pvBuffer);
        if (sctx.dwLower || sctx.dwUpper) pDelC(&sctx);
    }

    /* 40-byte Type 1 WITH OEM_DOMAIN_SUPPLIED (0x1000) or OEM_WORKSTATION_SUPPLIED (0x2000) and OOB fields -> SEC_E_INVALID_TOKEN */
    {
        BYTE t1_bad[40];
        memcpy(t1_bad, t1_trunc, 40);
        wr32(t1_bad + 12, 0xA2089207u); /* OEM_DOMAIN_SUPPLIED */
        wr16(t1_bad + 16, 8); wr16(t1_bad + 18, 8); wr32(t1_bad + 20, 36); /* 36+8 > 40 */
        F21_SECBUF ib = { 40, 2, t1_bad }, ob = { 0, 2, NULL };
        F21_SECBD id = { 0, 1, &ib }, od = { 0, 1, &ob };
        F21_SECH sctx = {0}; ULONG sa = 0;
        LONG st = pAsc(&scred, NULL, &id, 0x100u, 0x10, &sctx, &od, &sa, NULL);
        CHECK(st == (LONG)0x80090308, "#85 NTLM Type 1 OOB OEM_DOMAIN_SUPPLIED -> INVALID_TOKEN (0x%lx)", (unsigned long)st);
        if (ob.pvBuffer) pFcb(ob.pvBuffer);
        if (sctx.dwLower || sctx.dwUpper) pDelC(&sctx);

        memcpy(t1_bad, t1_trunc, 40);
        wr32(t1_bad + 12, 0xA208A207u); /* OEM_WORKSTATION_SUPPLIED */
        wr16(t1_bad + 24, 10); wr16(t1_bad + 26, 4); wr32(t1_bad + 28, 32); /* len > max */
        ib.cbBuffer = 40; ob.cbBuffer = 0; ob.pvBuffer = NULL; memset(&sctx, 0, sizeof sctx);
        st = pAsc(&scred, NULL, &id, 0x100u, 0x10, &sctx, &od, &sa, NULL);
        CHECK(st == (LONG)0x80090308, "#85 NTLM Type 1 bad OEM_WORKSTATION_SUPPLIED -> INVALID_TOKEN (0x%lx)", (unsigned long)st);
        if (ob.pvBuffer) pFcb(ob.pvBuffer);
        if (sctx.dwLower || sctx.dwUpper) pDelC(&sctx);
    }

    /* Valid 48-byte Type 1 with in-bounds OEM domain + workstation -> accepted */
    {
        BYTE t1_ok[48];
        memset(t1_ok, 0, sizeof t1_ok);
        memcpy(t1_ok, t1_trunc, 40);
        wr32(t1_ok + 12, 0xA208B207u); /* DOMAIN_SUPPLIED | WORKSTATION_SUPPLIED | VERSION */
        wr16(t1_ok + 16, 4); wr16(t1_ok + 18, 4); wr32(t1_ok + 20, 40);
        wr16(t1_ok + 24, 4); wr16(t1_ok + 26, 4); wr32(t1_ok + 28, 44);
        memcpy(t1_ok + 40, "DOM1WKS1", 8);
        F21_SECBUF ib = { 48, 2, t1_ok }, ob = { 0, 2, NULL };
        F21_SECBD id = { 0, 1, &ib }, od = { 0, 1, &ob };
        F21_SECH sctx = {0}; ULONG sa = 0;
        LONG st = pAsc(&scred, NULL, &id, 0x100u, 0x10, &sctx, &od, &sa, NULL);
        CHECK(st == 0x00090312, "#85 NTLM Type 1 valid 48B domain+ws -> CONTINUE_NEEDED (0x%lx)", (unsigned long)st);
        if (ob.pvBuffer) pFcb(ob.pvBuffer);
        if (sctx.dwLower || sctx.dwUpper) pDelC(&sctx);
    }

    /* Sibling Type 2: 50-byte CHALLENGE_MESSAGE with VERSION flag (<56B) -> SEC_E_INVALID_TOKEN */
    {
        F21_SECH cctx = {0}; ULONG ca = 0;
        F21_SECBUF ob = { 0, 2, NULL }; F21_SECBD od = { 0, 1, &ob };
        if (pIscW(&ccred, NULL, NULL, 0x100u | 0x1001Cu, 0, 0x10, NULL, 0, &cctx, &od, &ca, NULL) == 0x00090312) {
            if (ob.pvBuffer) pFcb(ob.pvBuffer);
            BYTE t2_trunc[50];
            memset(t2_trunc, 0, sizeof t2_trunc);
            memcpy(t2_trunc, "NTLMSSP\0", 8);
            wr32(t2_trunc + 8, 2);
            wr32(t2_trunc + 20, 0xA2088207u); /* VERSION set, len 50 < 56 */
            F21_SECBUF ib = { 50, 2, t2_trunc }; F21_SECBD id = { 0, 1, &ib };
            ob.cbBuffer = 0; ob.pvBuffer = NULL;
            LONG st = pIscW(&ccred, &cctx, NULL, 0x100u | 0x1001Cu, 0, 0x10, &id, 0, &cctx, &od, &ca, NULL);
            CHECK(st == (LONG)0x80090308, "#85 sibling NTLM Type 2 VERSION 50B -> INVALID_TOKEN (0x%lx)", (unsigned long)st);
            if (ob.pvBuffer) pFcb(ob.pvBuffer);
            pDelC(&cctx);
        }
    }

    /* End-to-end NTLM loopback 3-leg handshake + Encrypt/DecryptMessage */
    {
        F21_SECH cctx = {0}, sctx = {0}; ULONG ca = 0, sa = 0;
        F21_SECBUF t1 = {0, 2, NULL}, t2 = {0, 2, NULL}, t3 = {0, 2, NULL};
        F21_SECBD d1 = {0, 1, &t1}, d2 = {0, 1, &t2}, d3 = {0, 1, &t3};
        CHECK(pIscW(&ccred, NULL, NULL, 0x100u | 0x1001Cu, 0, 0x10, NULL, 0, &cctx, &d1, &ca, NULL) == 0x00090312, "#85 NTLM e2e leg 1");
        CHECK(pAsc(&scred, NULL, &d1, 0x100u | 0x2001Cu, 0x10, &sctx, &d2, &sa, NULL) == 0x00090312, "#85 NTLM e2e leg 2");
        CHECK(pIscW(&ccred, &cctx, NULL, 0x100u | 0x1001Cu, 0, 0x10, &d2, 0, &cctx, &d3, &ca, NULL) == 0, "#85 NTLM e2e leg 3");
        CHECK(pAsc(&scred, &sctx, &d3, 0x2001Cu, 0x10, &sctx, NULL, &sa, NULL) == 0, "#85 NTLM e2e leg 4");
        char msg[] = "Wave F21 NTLM seal check";
        char ref[64]; strcpy(ref, msg);
        BYTE sig[16] = {0};
        F21_SECBUF sb[2] = { { (ULONG)strlen(msg), 1, msg }, { 16, 2, sig } };
        F21_SECBD sd = { 0, 2, sb };
        ULONG qop = 0;
        CHECK(pEnc(&cctx, 0, &sd, 1) == 0 && memcmp(msg, ref, strlen(ref)) != 0, "#85 NTLM e2e EncryptMessage");
        CHECK(pDec(&sctx, &sd, 1, &qop) == 0 && memcmp(msg, ref, strlen(ref)) == 0, "#85 NTLM e2e DecryptMessage");
        if (t1.pvBuffer) pFcb(t1.pvBuffer);
        if (t2.pvBuffer) pFcb(t2.pvBuffer);
        if (t3.pvBuffer) pFcb(t3.pvBuffer);
        if (cctx.dwLower || cctx.dwUpper) pDelC(&cctx);
        if (sctx.dwLower || sctx.dwUpper) pDelC(&sctx);
    }

    pFreeC(&scred);
    pFreeC(&ccred);
}

static void test_bug86_credui(void)
{
    HMODULE hCui = LoadLibraryA("credui.dll");
    CHECK(hCui != NULL, "#86 load credui.dll");
    if (!hCui) return;

    typedef LONG (WINAPI *unm_t)(const BYTE *, ULONG, F21_CREDUI_CTX **);
    typedef LONG (WINAPI *upd_t)(HANDLE, const GUID *, ULONG, const BYTE *);
    typedef LONG (WINAPI *get_t)(HANDLE, const GUID *, LUID *, F21_CUI_VEC **, HANDLE *);
    unm_t pUnm = (unm_t)(void *)GetProcAddress(hCui, "SspiUnmarshalCredUIContext");
    upd_t pUpd = (upd_t)(void *)GetProcAddress(hCui, "SspiUpdateCredentials");
    get_t pGet = (get_t)(void *)GetProcAddress(hCui, "SspiGetCredUIContext");
    CHECK(pUnm && pUpd && pGet, "#86 credui exports resolved");
    if (!pUnm || !pUpd || !pGet) return;

    static const GUID kStructSspipfc = { 0x3c3e93d9, 0xd96b, 0x49b5, { 0x94, 0xa7, 0x45, 0x85, 0x92, 0x08, 0x83, 0x37 } };
    static const GUID kStructCuiCtx  = { 0xc2fffe6f, 0x503d, 0x4c3d, { 0xa9, 0x5e, 0xbc, 0xe8, 0x21, 0x21, 0x3d, 0x44 } };
    static const GUID kCredPwd       = { 0x28bfc32f, 0x10f6, 0x4738, { 0x98, 0xd1, 0x1a, 0xc0, 0x61, 0xdf, 0x71, 0x6a } };
    static const GUID kCredUnk       = { 0xdeadbeef, 0x1234, 0x5678, { 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44 } };

    const BYTE payload[] = "f21_user:f21_secret";
    const BYTE updated[] = "f21_user:f21_rotated";
    BYTE marsh[192];
    memset(marsh, 0, sizeof marsh);
    F21_MARSH_CTX *mc = (F21_MARSH_CTX *)marsh;
    mc->cbHeaderLength = sizeof *mc;
    mc->MarshaledDataType = kCredPwd;
    mc->MarshaledDataOffset = sizeof *mc;
    mc->MarshaledDataLength = (USHORT)sizeof payload;
    memcpy(marsh + sizeof *mc, payload, sizeof payload);

    /* Reject unrecognized StructureType (kCredPwd, zero, random) -> SEC_E_INVALID_TOKEN (0x80090308) */
    F21_CREDUI_CTX *ctx = (F21_CREDUI_CTX *)(ULONG_PTR)0x1;
    mc->StructureType = kCredPwd;
    CHECK(pUnm(marsh, (ULONG)(sizeof *mc + sizeof payload), &ctx) == (LONG)0x80090308 && ctx == NULL,
          "#86 rejects kCredPwd StructureType");
    memset(&mc->StructureType, 0, sizeof mc->StructureType);
    CHECK(pUnm(marsh, (ULONG)(sizeof *mc + sizeof payload), &ctx) == (LONG)0x80090308 && ctx == NULL,
          "#86 rejects zero StructureType");
    mc->StructureType = kCredUnk;
    CHECK(pUnm(marsh, (ULONG)(sizeof *mc + sizeof payload), &ctx) == (LONG)0x80090308 && ctx == NULL,
          "#86 rejects unknown StructureType");

    /* Accept both CREDUIWIN_STRUCTURE_TYPE_SSPIPFC and SSPIPFC_STRUCTURE_TYPE_CREDUI_CONTEXT */
    const GUID *valid_st[2] = { &kStructSspipfc, &kStructCuiCtx };
    for (int i = 0; i < 2; i++) {
        mc->StructureType = *valid_st[i];
        ctx = NULL;
        LONG st = pUnm(marsh, (ULONG)(sizeof *mc + sizeof payload), &ctx);
        CHECK(st == 0 && ctx != NULL && ctx->CredUIContextHandle != NULL, "#86 valid StructureType[%d] st=0x%lx", i, (unsigned long)st);
        if (st == 0 && ctx) {
            CHECK(pUpd(ctx->CredUIContextHandle, &kCredPwd, (ULONG)sizeof updated, updated) == 0, "#86 SspiUpdateCredentials[%d]", i);
            F21_CUI_VEC *vec = NULL;
            HANDLE tok = NULL;
            LONG sg = pGet(ctx->CredUIContextHandle, &kCredPwd, NULL, &vec, &tok);
            int eq = 0;
            if (sg == 0 && vec && vec->CredUIContextCount >= 1) {
                F21_BYTE_VEC *bv = (F21_BYTE_VEC *)((BYTE *)vec + vec->CredUIContextArrayOffset);
                if (bv->ByteArrayLength == sizeof updated &&
                    memcmp((BYTE *)vec + bv->ByteArrayOffset, updated, sizeof updated) == 0)
                    eq = 1;
            }
            CHECK(sg == 0 && eq && tok != NULL, "#86 SspiGetCredUIContext[%d] round-trip eq=%d tok=%p", i, eq, tok);
            if (vec) LocalFree(vec);
            if (tok) CloseHandle(tok);
            vec = NULL;
            CHECK(pGet(ctx->CredUIContextHandle, &kCredUnk, NULL, &vec, NULL) == (LONG)0x80090305,
                  "#86 SspiGetCredUIContext unknown CredType -> SECPKG_NOT_FOUND");
            if (vec) LocalFree(vec);
            LocalFree(ctx);
        }
    }

    /* Flat SEC_WINNT_CREDUI_CONTEXT continues to work */
    struct {
        F21_CREDUI_CTX hdr;
        F21_USTR us;
        WCHAR name[32];
    } flat;
    memset(&flat, 0, sizeof flat);
    flat.hdr.cbHeaderLength = sizeof(F21_CREDUI_CTX);
    flat.hdr.dwAuthError = ERROR_LOGON_FAILURE;
    wcscpy(flat.name, L"flat.f21.test");
    flat.us.Length = (USHORT)(wcslen(flat.name) * sizeof(WCHAR));
    flat.us.MaximumLength = (USHORT)((wcslen(flat.name) + 1) * sizeof(WCHAR));
    flat.us.Buffer = flat.name;
    flat.hdr.TargetName = &flat.us;
    ctx = NULL;
    CHECK(pUnm((const BYTE *)&flat, (ULONG)sizeof flat, &ctx) == 0 && ctx != NULL &&
          ctx->TargetName && ctx->TargetName->Buffer && wcscmp(ctx->TargetName->Buffer, L"flat.f21.test") == 0,
          "#86 flat SEC_WINNT_CREDUI_CONTEXT preserved");
    if (ctx) LocalFree(ctx);
}

static void test_bug87_cred_backup(void)
{
    HMODULE hSh = LoadLibraryW(L"sechost.dll");
    CHECK(hSh != NULL, "#87 load sechost.dll");
    if (!hSh) return;

    typedef BOOL (WINAPI *bak_t)(HANDLE, LPCWSTR, void *, DWORD, DWORD);
    typedef BOOL (WINAPI *res_t)(LPCWSTR, void *, DWORD, DWORD);
    bak_t pBak = (bak_t)(void *)GetProcAddress(hSh, "CredBackupCredentials");
    res_t pRes = (res_t)(void *)GetProcAddress(hSh, "CredRestoreCredentials");
    CHECK(pBak && pRes, "#87 CredBackupCredentials / CredRestoreCredentials resolved");
    if (!pBak || !pRes) return;

    WCHAR tmp_dir[MAX_PATH], bak_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(bak_path, MAX_PATH, L"%ls\\f21_cred_%lu.bak", tmp_dir, (unsigned long)GetCurrentProcessId());
    BYTE key[16], bad_key[16];
    memset(key, 0x3C, sizeof key);
    memset(bad_key, 0xC3, sizeof bad_key);

    HANDLE hTok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE | TOKEN_ADJUST_PRIVILEGES, &hTok) && hTok,
          "#87 OpenProcessToken");
    if (!hTok) return;

    /* Ensure SeBackupPrivilege starts disabled */
    TOKEN_PRIVILEGES tp = {0};
    tp.PrivilegeCount = 1;
    CHECK(LookupPrivilegeValueW(NULL, L"SeBackupPrivilege", &tp.Privileges[0].Luid), "#87 LookupPrivilegeValueW(SeBackupPrivilege)");
    tp.Privileges[0].Attributes = 0;
    AdjustTokenPrivileges(hTok, FALSE, &tp, 0, NULL, NULL);

    /* Precedence checks without SeBackupPrivilege */
    SetLastError(0);
    CHECK(!pBak(NULL, NULL, key, sizeof key, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "#87 CredBackup(NULL, NULL) -> 87 (got %lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pBak(hTok, NULL, key, sizeof key, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "#87 CredBackup(hTok, NULL) safe -> 87 (got %lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pBak(NULL, L"", key, sizeof key, 0) && GetLastError() == ERROR_ACCESS_DENIED,
          "#87 CredBackup(NULL, empty) -> 5 (got %lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pBak(NULL, bak_path, key, sizeof key, 0) && GetLastError() == ERROR_ACCESS_DENIED,
          "#87 CredBackup(NULL, path) -> 5 (got %lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pBak((HANDLE)(ULONG_PTR)0x1234, bak_path, key, sizeof key, 0) && GetLastError() == ERROR_INVALID_HANDLE,
          "#87 CredBackup(bogus tok) -> 6 (got %lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pBak(hTok, L"", key, sizeof key, 0) && GetLastError() == ERROR_ACCESS_DENIED,
          "#87 CredBackup(hTok unpriv, empty) -> 5 (got %lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pBak(hTok, bak_path, key, sizeof key, 0) && GetLastError() == ERROR_ACCESS_DENIED,
          "#87 CredBackup(hTok unpriv, path) -> 5 (got %lu)", (unsigned long)GetLastError());

    /* Enable SeBackupPrivilege: empty path now returns 87; valid path completes full backup/restore round-trip */
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    CHECK(AdjustTokenPrivileges(hTok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS,
          "#87 enable SeBackupPrivilege (gle=%lu)", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!pBak(hTok, L"", key, sizeof key, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "#87 CredBackup(hTok priv, empty) -> 87 (got %lu)", (unsigned long)GetLastError());

    const WCHAR *tgt = L"TitaniaF21_BackupTarget";
    const char *sec = "WaveF21BackupSecret!";
    CREDENTIALW cw;
    memset(&cw, 0, sizeof cw);
    cw.Type = CRED_TYPE_GENERIC;
    cw.TargetName = (LPWSTR)tgt;
    cw.UserName = (LPWSTR)L"f21_user";
    cw.CredentialBlob = (LPBYTE)sec;
    cw.CredentialBlobSize = (DWORD)strlen(sec);
    cw.Persist = CRED_PERSIST_LOCAL_MACHINE;
    CHECK(CredWriteW(&cw, 0), "#87 CredWriteW");
    CHECK(pBak(hTok, bak_path, key, sizeof key, 0), "#87 CredBackupCredentials(priv) gle=%lu", (unsigned long)GetLastError());

    CHECK(CredDeleteW(tgt, CRED_TYPE_GENERIC, 0), "#87 CredDeleteW");
    PCREDENTIALW got = NULL;
    CHECK(!CredReadW(tgt, CRED_TYPE_GENERIC, 0, &got), "#87 CredReadW confirms deleted");
    CHECK(!pRes(bak_path, bad_key, sizeof bad_key, 0), "#87 CredRestoreCredentials rejects wrong key");
    CHECK(pRes(bak_path, key, sizeof key, 0), "#87 CredRestoreCredentials restores with right key");
    CHECK(CredReadW(tgt, CRED_TYPE_GENERIC, 0, &got) && got != NULL &&
          got->CredentialBlobSize == strlen(sec) && memcmp(got->CredentialBlob, sec, strlen(sec)) == 0,
          "#87 restored credential matches");
    if (got) CredFree(got);

    CredDeleteW(tgt, CRED_TYPE_GENERIC, 0);
    DeleteFileW(bak_path);
    tp.Privileges[0].Attributes = 0;
    AdjustTokenPrivileges(hTok, FALSE, &tp, 0, NULL, NULL);
    CloseHandle(hTok);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_bug83_84_schannel();
    test_bug85_ntlm();
    test_bug86_credui();
    test_bug87_cred_backup();
    if (g_fail) {
        printf("TEST_FUZZ_F21_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_FUZZ_F21_1440 OK (%d passed)\n", g_pass);
    return 0;
}
