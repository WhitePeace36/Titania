/*
 * test_stubs_p0_w5_1440.c: Dual-arch regression tests for Whole-Codebase P0 Unimplemented Stubs Wave 5:
 *   1. src/schannel.cpp         : NTLM MIC + workstation + legacy non-ESS sign/seal, NTLM Export/ImportSecurityContext,
 *                                 SetContextAttributes / SetCredentialsAttributes, multi-TLS_PARAMETERS ALPN
 *   2. src/rpcproxy.cpp         : /Oicf stubless proxy/stub marshaling (including synthesized pServerInfo vtable)
 *   3. src/oleaut32_typelib.cpp : CLSID_PSOAInterface / CLSID_PSDispatch CreateProxy + CreateStub + Invoke round-trip
 *   4. src/p2_inst_ext.cpp      : wimgapi.dll Capture / Load / GetImageCount / GetImageInfo / Apply / Extract / Export / Split / Enum
 *   5. src/p3_zero_empty.cpp    : msdelta.dll real PA30 binary delta header & LZXD/raw decoding + Create/Apply/GetDeltaInfo round-trip
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <rpc.h>
#include <rpcndr.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static void wr16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }
static WORD rd16(const BYTE *p) { return (WORD)p[0] | ((WORD)p[1] << 8); }
static DWORD rd32(const BYTE *p) { return (DWORD)p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24); }

/* ==================================================================
 * 1. Schannel / NTLM
 * ================================================================== */
typedef struct { ULONG_PTR dwLower, dwUpper; } T_SECH;
typedef struct { ULONG cbBuffer, BufferType; void *pvBuffer; } T_SECBUF;
typedef struct { ULONG ulVersion, cBuffers; T_SECBUF *pBuffers; } T_SECBD;
typedef struct {
    WCHAR *User; ULONG UserLength;
    WCHAR *Domain; ULONG DomainLength;
    WCHAR *Password; ULONG PasswordLength;
    ULONG Flags;
} T_AUTH_ID_W;
typedef struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } T_USTR;
typedef struct {
    DWORD cAlpnIds;
    const T_USTR *rgstrAlpnIds;
    DWORD grbitDisabledProtocols;
    DWORD cDisabledCrypto;
    const void *pDisabledCrypto;
    DWORD dwFlags;
} T_TLS_PARAMS;
typedef struct {
    DWORD dwVersion, dwCredFormat, cCreds;
    const void *paCred, *hRootStore;
    DWORD cMappers;
    const void *aphMappers;
    DWORD dwSessionLifespan, dwFlags, cTlsParameters;
    const T_TLS_PARAMS *pTlsParameters;
} T_SCH_CRED5;
typedef struct { ULONG dwVersion; void *fn[29]; } T_SFT;

static void test_schannel_ntlm(void)
{
    HMODULE hSec = LoadLibraryA("secur32.dll");
    CHECK(hSec != NULL, "LoadLibrary(secur32.dll)");
    if (!hSec) return;

    typedef LONG (WINAPI *acq_w_t)(const WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *, T_SECH *, int64_t *);
    typedef LONG (WINAPI *free_c_t)(T_SECH *);
    typedef LONG (WINAPI *isc_w_t)(T_SECH *, T_SECH *, const WCHAR *, ULONG, ULONG, ULONG, T_SECBD *, ULONG, T_SECH *, T_SECBD *, ULONG *, int64_t *);
    typedef LONG (WINAPI *asc_t)(T_SECH *, T_SECH *, T_SECBD *, ULONG, ULONG, T_SECH *, T_SECBD *, ULONG *, int64_t *);
    typedef LONG (WINAPI *del_c_t)(T_SECH *);
    typedef LONG (WINAPI *fcb_t)(void *);
    typedef LONG (WINAPI *msig_t)(T_SECH *, ULONG, T_SECBD *, ULONG);
    typedef LONG (WINAPI *vsig_t)(T_SECH *, T_SECBD *, ULONG, ULONG *);
    typedef LONG (WINAPI *enc_t)(T_SECH *, ULONG, T_SECBD *, ULONG);
    typedef LONG (WINAPI *dec_t)(T_SECH *, T_SECBD *, ULONG, ULONG *);
    typedef LONG (WINAPI *exp_t)(T_SECH *, ULONG, T_SECBUF *, void **);
    typedef LONG (WINAPI *imp_w_t)(const WCHAR *, T_SECBUF *, void *, T_SECH *);
    typedef LONG (WINAPI *sca_w_t)(T_SECH *, ULONG, void *, ULONG);
    typedef LONG (WINAPI *qca_w_t)(T_SECH *, ULONG, void *);
    typedef T_SFT *(WINAPI *isi_w_t)(void);

    acq_w_t pAcqW = (acq_w_t)(void *)GetProcAddress(hSec, "AcquireCredentialsHandleW");
    free_c_t pFreeC = (free_c_t)(void *)GetProcAddress(hSec, "FreeCredentialsHandle");
    isc_w_t pIscW = (isc_w_t)(void *)GetProcAddress(hSec, "InitializeSecurityContextW");
    asc_t pAsc = (asc_t)(void *)GetProcAddress(hSec, "AcceptSecurityContext");
    del_c_t pDelC = (del_c_t)(void *)GetProcAddress(hSec, "DeleteSecurityContext");
    fcb_t pFcb = (fcb_t)(void *)GetProcAddress(hSec, "FreeContextBuffer");
    msig_t pMSig = (msig_t)(void *)GetProcAddress(hSec, "MakeSignature");
    vsig_t pVSig = (vsig_t)(void *)GetProcAddress(hSec, "VerifySignature");
    enc_t pEnc = (enc_t)(void *)GetProcAddress(hSec, "EncryptMessage");
    dec_t pDec = (dec_t)(void *)GetProcAddress(hSec, "DecryptMessage");
    exp_t pExp = (exp_t)(void *)GetProcAddress(hSec, "ExportSecurityContext");
    imp_w_t pImpW = (imp_w_t)(void *)GetProcAddress(hSec, "ImportSecurityContextW");
    sca_w_t pScaW = (sca_w_t)(void *)GetProcAddress(hSec, "SetContextAttributesW");
    sca_w_t pScaA = (sca_w_t)(void *)GetProcAddress(hSec, "SetContextAttributesA");
    qca_w_t pQcaW = (qca_w_t)(void *)GetProcAddress(hSec, "QueryContextAttributesW");
    isi_w_t pIsiW = (isi_w_t)(void *)GetProcAddress(hSec, "InitSecurityInterfaceW");
    CHECK(pAcqW && pFreeC && pIscW && pAsc && pDelC && pFcb && pMSig && pVSig && pEnc && pDec && pExp && pImpW && pScaW && pScaA && pQcaW && pIsiW,
          "secur32 exports resolved");

    /* 1a. Remote NTLM Type 2 without ESS -> MIC + Workstation + Legacy RC4/CRC32 sign/seal */
    {
        WCHAR usr[] = L"alice", dom[] = L"CORP", pwd[] = L"Secret123!";
        T_AUTH_ID_W aid = { usr, 5, dom, 4, pwd, 10, 2 /* SEC_WINNT_AUTH_IDENTITY_UNICODE */ };
        T_SECH cred = {0}, ctx = {0};
        LONG st = pAcqW(NULL, L"NTLM", 2 /* OUTBOUND */, NULL, &aid, NULL, NULL, &cred, NULL);
        CHECK(st == 0, "NTLM AcquireCredentialsHandleW explicit st=0x%lx", (unsigned long)st);
        T_SECBUF ob = { 0, 2, NULL }; T_SECBD od = { 0, 1, &ob };
        ULONG attr = 0;
        st = pIscW(&cred, NULL, L"HTTP/srv.corp", 0x100 | 0x1001C /* ALLOC|CONF|INT|REP|SEQ */, 0, 0x10, NULL, 0, &ctx, &od, &attr, NULL);
        CHECK(st == 0x00090312 && ob.cbBuffer >= 40 && ob.pvBuffer != NULL, "NTLM Stage 1 st=0x%lx len=%lu", (unsigned long)st, (unsigned long)ob.cbBuffer);
        if (ob.pvBuffer) pFcb(ob.pvBuffer);

        /* Craft a real remote-server Type 2 challenge WITHOUT NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY (0x00080000) */
        BYTE chg[80];
        memset(chg, 0, sizeof chg);
        memcpy(chg, "NTLMSSP\0", 8);
        wr32(chg + 8, 2); /* Type 2 */
        /* Flags: UNICODE(1)|SIGN(0x10)|SEAL(0x20)|TARGET_INFO(0x800000)|128(0x20000000)|KEY_EXCH(0x40000000) — NO ESS! */
        wr32(chg + 20, 0x60800031u);
        for (int i = 0; i < 8; i++) chg[24 + i] = (BYTE)(0xA1 + i); /* ServerChallenge */
        /* TargetInfo at offset 56: MsvAvTimestamp (id=7, len=8) + MsvAvEOL (id=0, len=0) = 16 bytes */
        wr16(chg + 40, 16); wr16(chg + 42, 16); wr32(chg + 44, 56);
        wr16(chg + 56, 7); wr16(chg + 58, 8);
        wr32(chg + 60, 0x11223344u); wr32(chg + 64, 0x01DB0000u);
        wr16(chg + 68, 0); wr16(chg + 70, 0);

        T_SECBUF ib = { 72, 2, chg }; T_SECBD id = { 0, 1, &ib };
        ob.cbBuffer = 0; ob.pvBuffer = NULL;
        st = pIscW(&cred, &ctx, L"HTTP/srv.corp", 0x100 | 0x1001C, 0, 0x10, &id, 0, &ctx, &od, &attr, NULL);
        CHECK(st == 0 && ob.pvBuffer != NULL && ob.cbBuffer >= 88,
              "NTLM Stage 2 legacy non-ESS + MIC st=0x%lx len=%lu", (unsigned long)st, (unsigned long)ob.cbBuffer);
        if (st == 0 && ob.pvBuffer && ob.cbBuffer >= 88) {
            const BYTE *m3 = (const BYTE *)ob.pvBuffer;
            WORD ws_len = rd16(m3 + 44);
            DWORD nt_off = rd32(m3 + 24);
            WORD nt_len = rd16(m3 + 20);
            int mic_nz = 0;
            for (int i = 0; i < 16; i++) if (m3[72 + i]) mic_nz = 1;
            CHECK(ws_len > 0, "NTLM Type 3 includes non-empty Workstation name (len=%u)", (unsigned)ws_len);
            CHECK(nt_off >= 88 && mic_nz, "NTLM Type 3 includes 16-byte non-zero MIC (nt_off=%lu)", (unsigned long)nt_off);
            /* Verify MsvAvFlags=0x00000002 present inside NtChallengeResponse TargetInfo */
            int found_avf = 0;
            if (nt_off + nt_len <= ob.cbBuffer && nt_len >= 48) {
                const BYTE *av = m3 + nt_off + 44;
                size_t av_rem = nt_len - 44;
                for (size_t p = 0; p + 4 <= av_rem;) {
                    WORD aid_t = rd16(av + p), alen = rd16(av + p + 2);
                    if (aid_t == 0 || alen > av_rem - p - 4) break;
                    if (aid_t == 6 && alen == 4 && (rd32(av + p + 4) & 2u)) found_avf = 1;
                    p += 4 + alen;
                }
            }
            CHECK(found_avf, "NTLM Type 3 NtChallengeResponse sets MsvAvFlags=0x0002 (MIC present)");
            pFcb(ob.pvBuffer);

            /* Legacy non-ESS EncryptMessage + MakeSignature */
            char msg[] = "Legacy NTLM payload!";
            char orig[32]; strcpy(orig, msg);
            BYTE sig[16] = {0};
            T_SECBUF sb[2] = { { (ULONG)strlen(msg), 1, msg }, { 16, 2, sig } };
            T_SECBD sd = { 0, 2, sb };
            st = pEnc(&ctx, 0, &sd, 0);
            CHECK(st == 0 && rd32(sig) == 1 && memcmp(msg, orig, strlen(orig)) != 0,
                  "NTLM legacy non-ESS EncryptMessage st=0x%lx", (unsigned long)st);
            BYTE sig2[16] = {0};
            T_SECBUF sb2[2] = { { (ULONG)strlen(orig), 1, orig }, { 16, 2, sig2 } };
            T_SECBD sd2 = { 0, 2, sb2 };
            st = pMSig(&ctx, 0, &sd2, 0);
            CHECK(st == 0 && rd32(sig2) == 1, "NTLM legacy non-ESS MakeSignature st=0x%lx", (unsigned long)st);
        }
        pDelC(&ctx);
        pFreeC(&cred);
    }

    /* 1b. NTLM ExportSecurityContext -> ImportSecurityContextW round-trip */
    {
        T_SECH ccred = {0}, scred = {0}, cctx = {0}, sctx = {0}, imp = {0};
        CHECK(pAcqW(NULL, L"NTLM", 2, NULL, NULL, NULL, NULL, &ccred, NULL) == 0, "NTLM loopback client cred");
        CHECK(pAcqW(NULL, L"NTLM", 1, NULL, NULL, NULL, NULL, &scred, NULL) == 0, "NTLM loopback server cred");
        T_SECBUF t1 = {0, 2, NULL}, t2 = {0, 2, NULL}, t3 = {0, 2, NULL};
        T_SECBD d1 = {0, 1, &t1}, d2 = {0, 1, &t2}, d3 = {0, 1, &t3};
        ULONG ca = 0, sa = 0;
        CHECK(pIscW(&ccred, NULL, NULL, 0x100 | 0x1001C, 0, 0x10, NULL, 0, &cctx, &d1, &ca, NULL) == 0x00090312, "NTLM loop 1");
        CHECK(pAsc(&scred, NULL, &d1, 0x100 | 0x2001C, 0x10, &sctx, &d2, &sa, NULL) == 0x00090312, "NTLM loop 2");
        CHECK(pIscW(&ccred, &cctx, NULL, 0x100 | 0x1001C, 0, 0x10, &d2, 0, &cctx, &d3, &ca, NULL) == 0, "NTLM loop 3");
        CHECK(pAsc(&scred, &sctx, &d3, 0x2001C, 0x10, &sctx, NULL, &sa, NULL) == 0, "NTLM loop 4");
        if (t1.pvBuffer) pFcb(t1.pvBuffer);
        if (t2.pvBuffer) pFcb(t2.pvBuffer);
        if (t3.pvBuffer) pFcb(t3.pvBuffer);

        T_SECBUF packed = {0, 0, NULL};
        LONG st = pExp(&cctx, 2 /* DELETE_OLD */, &packed, NULL);
        CHECK(st == 0 && packed.pvBuffer && packed.cbBuffer >= 64, "NTLM ExportSecurityContext st=0x%lx cb=%lu", (unsigned long)st, (unsigned long)packed.cbBuffer);
        if (st == 0 && packed.pvBuffer) {
            st = pImpW(L"NTLM", &packed, NULL, &imp);
            CHECK(st == 0, "NTLM ImportSecurityContextW st=0x%lx", (unsigned long)st);
            pFcb(packed.pvBuffer);
            if (st == 0) {
                char pay[] = "Exported NTLM secret message";
                char expected[64]; strcpy(expected, pay);
                BYTE tok[16] = {0};
                T_SECBUF sb[2] = { { (ULONG)strlen(pay), 1, pay }, { 16, 2, tok } };
                T_SECBD sd = { 0, 2, sb };
                CHECK(pEnc(&imp, 0, &sd, 5) == 0 && memcmp(pay, expected, strlen(expected)) != 0, "NTLM imported EncryptMessage");
                ULONG qop = 0;
                CHECK(pDec(&sctx, &sd, 5, &qop) == 0 && memcmp(pay, expected, strlen(expected)) == 0, "NTLM server DecryptMessage matches");
                pDelC(&imp);
            }
        }
        pDelC(&sctx); pFreeC(&ccred); pFreeC(&scred);
    }

    /* 1c. Multi-TLS_PARAMETERS ALPN + SetContextAttributes + SetCredentialsAttributes */
    {
        WCHAR w_h2[] = L"h2", w_h1[] = L"http/1.1";
        T_USTR alpn0 = { 4, 6, w_h2 };
        T_USTR alpn1 = { 16, 18, w_h1 };
        T_TLS_PARAMS tps[2];
        memset(tps, 0, sizeof tps);
        tps[0].cAlpnIds = 1; tps[0].rgstrAlpnIds = &alpn0; tps[0].grbitDisabledProtocols = 0x00000800u; /* disable TLS 1.2 for h2 */
        tps[1].cAlpnIds = 1; tps[1].rgstrAlpnIds = &alpn1; tps[1].grbitDisabledProtocols = 0x00002000u; /* disable TLS 1.3 for http/1.1 */
        T_SCH_CRED5 sc5;
        memset(&sc5, 0, sizeof sc5);
        sc5.dwVersion = 5;
        sc5.cTlsParameters = 2;
        sc5.pTlsParameters = tps;
        T_SECH cred = {0}, ctx = {0};
        LONG st = pAcqW(NULL, L"Microsoft Unified Security Protocol Provider", 2, NULL, &sc5, NULL, NULL, &cred, NULL);
        CHECK(st == 0, "SCH_CREDENTIALS multi-TLS_PARAMETERS Acquire st=0x%lx", (unsigned long)st);
        if (st == 0) {
            /* SetCredentialsAttributes via SFT slot 27: KDC_PROXY_SETTINGS (3) is Kerberos/Negotiate-only (Win11 26100) */
            typedef LONG (WINAPI *scred_t)(T_SECH *, ULONG, void *, ULONG);
            T_SFT *sft = pIsiW();
            scred_t pSetCred = sft ? (scred_t)sft->fn[27] : NULL;
            if (pSetCred) {
                BYTE kdc[32];
                memset(kdc, 0, sizeof kdc);
                wr16(kdc + 8, 16); wr16(kdc + 10, 8); /* offset 16, len 8 ("kdc1") */
                memcpy(kdc + 16, L"kdc1", 8);
                CHECK(pSetCred(&cred, 3 /* KDC_PROXY_SETTINGS */, kdc, sizeof kdc) == (LONG)0x80090302,
                      "SetCredentialsAttributes KDC_PROXY_SETTINGS rejected on Schannel");
                CHECK(pSetCred(&cred, 0x68 /* UI_INFO */, kdc, 4) == 0, "SetCredentialsAttributes UI_INFO");
                T_SECH kcred = {0};
                if (pAcqW(NULL, L"Kerberos", 2, NULL, NULL, NULL, NULL, &kcred, NULL) == 0) {
                    CHECK(pSetCred(&kcred, 3 /* KDC_PROXY_SETTINGS */, kdc, sizeof kdc) == 0,
                          "SetCredentialsAttributes KDC_PROXY_SETTINGS accepted on Kerberos");
                    pFreeC(&kcred);
                }
                T_SECH badh = { 0xDEAD, 0xBEEF };
                CHECK(pSetCred(&badh, 3, kdc, sizeof kdc) == (LONG)0x80090301, "SetCredentialsAttributes invalid handle");
            }
            T_SECBUF ob = { 0, 2, NULL }; T_SECBD od = { 0, 1, &ob };
            ULONG attr = 0;
            st = pIscW(&cred, NULL, L"alpn.example.com", 0x100 | 0x80000, 0, 0x10, NULL, 0, &ctx, &od, &attr, NULL);
            CHECK(st == 0x00090312 && ob.pvBuffer && ob.cbBuffer > 50, "Multi-TLS_PARAMETERS ClientHello st=0x%lx len=%lu", (unsigned long)st, (unsigned long)ob.cbBuffer);
            if (ob.pvBuffer) {
                /* Win11 26100: TLS_PARAMETERS::rgstrAlpnIds scopes restrictions and does NOT emit ClientHello ALPN without SECBUFFER_APPLICATION_PROTOCOLS */
                int has_h2 = 0, has_h1 = 0;
                const BYTE *b = (const BYTE *)ob.pvBuffer;
                for (ULONG i = 0; i + 3 <= ob.cbBuffer; i++)
                    if (b[i] == 2 && b[i + 1] == 'h' && b[i + 2] == '2') has_h2 = 1;
                for (ULONG i = 0; i + 9 <= ob.cbBuffer; i++)
                    if (b[i] == 8 && memcmp(b + i + 1, "http/1.1", 8) == 0) has_h1 = 1;
                CHECK(!has_h2 && !has_h1, "Multi-TLS_PARAMETERS pInput=NULL omits ALPN (h2=%d http/1.1=%d)", has_h2, has_h1);
                pFcb(ob.pvBuffer);
            }
            /* Caller-supplied SECBUFFER_APPLICATION_PROTOCOLS emits ALPN into ClientHello */
            {
                BYTE alpn_buf[32];
                memset(alpn_buf, 0, sizeof alpn_buf);
                /* SEC_APPLICATION_PROTOCOLS: ProtocolListsSize(4), ProtocolList{ Ext=2(4), Size=12(2), "\2h2\x08http/1.1" } */
                wr32(alpn_buf + 0, 18);
                wr32(alpn_buf + 4, 2 /* SecApplicationProtocolNegotiationExt_ALPN */);
                wr16(alpn_buf + 8, 12);
                alpn_buf[10] = 2; memcpy(alpn_buf + 11, "h2", 2);
                alpn_buf[13] = 8; memcpy(alpn_buf + 14, "http/1.1", 8);
                T_SECBUF ib_a = { 22, 18 /* SECBUFFER_APPLICATION_PROTOCOLS */, alpn_buf };
                T_SECBD id_a = { 0, 1, &ib_a };
                T_SECBUF ob_a = { 0, 2, NULL }; T_SECBD od_a = { 0, 1, &ob_a };
                T_SECH ctx_a = {0}; ULONG attr_a = 0;
                LONG st_a = pIscW(&cred, NULL, L"alpn.example.com", 0x100 | 0x80000, 0, 0x10, &id_a, 0, &ctx_a, &od_a, &attr_a, NULL);
                int has_h2 = 0, has_h1 = 0;
                if (st_a == 0x00090312 && ob_a.pvBuffer) {
                    const BYTE *b = (const BYTE *)ob_a.pvBuffer;
                    for (ULONG i = 0; i + 3 <= ob_a.cbBuffer; i++)
                        if (b[i] == 2 && b[i + 1] == 'h' && b[i + 2] == '2') has_h2 = 1;
                    for (ULONG i = 0; i + 9 <= ob_a.cbBuffer; i++)
                        if (b[i] == 8 && memcmp(b + i + 1, "http/1.1", 8) == 0) has_h1 = 1;
                    pFcb(ob_a.pvBuffer);
                }
                CHECK(st_a == 0x00090312 && has_h2 && has_h1, "SECBUFFER_APPLICATION_PROTOCOLS ClientHello embeds h2=%d http/1.1=%d", has_h2, has_h1);
                if (ctx_a.dwLower || ctx_a.dwUpper) pDelC(&ctx_a);
            }
            /* Win11 26100: 0x6B (KEYING_MATERIAL) & 0x1C rejected on TLS; SECPKG_ATTR_DTLS_MTU (0x22) supported on DTLS only */
            WORD mtu = 1350, got_mtu = 0;
            CHECK(pScaW(&ctx, 0x6B /* KEYING_MATERIAL */, &mtu, sizeof mtu) == (LONG)0x80090302, "SetContextAttributesW 0x6B unsupported");
            CHECK(pQcaW(&ctx, 0x6B, &got_mtu) == (LONG)0x80090301, "QueryContextAttributesW 0x6B pre-handshake invalid handle");
            CHECK(pScaW(&ctx, 0x22 /* SECPKG_ATTR_DTLS_MTU */, &mtu, sizeof mtu) == (LONG)0x80090302, "SetContextAttributesW DTLS_MTU rejected on TLS");
            BYTE ap[264]; memset(ap, 0, sizeof ap); ap[8] = 2; ap[9] = 'h'; ap[10] = '2';
            CHECK(pScaW(&ctx, 0x23 /* APPLICATION_PROTOCOL */, ap, sizeof ap) == 0, "SetContextAttributesW APPLICATION_PROTOCOL");
            const WCHAR *tgt = L"new.example.com";
            CHECK(pScaW(&ctx, 0x1C, (void *)&tgt, sizeof tgt) == (LONG)0x80090302, "SetContextAttributesW 0x1C unsupported");
            const char *tgt_a = "ansi.example.com";
            CHECK(pScaA(&ctx, 0x1C, (void *)&tgt_a, sizeof tgt_a) == (LONG)0x80090302, "SetContextAttributesA 0x1C unsupported");
            /* Real DTLS context supports SECPKG_ATTR_DTLS_MTU (0x22 = 34) */
            {
                BYTE dtls_cred4[80];
                memset(dtls_cred4, 0, sizeof dtls_cred4);
                wr32(dtls_cred4, 4); /* SCHANNEL_CRED_VERSION */
                size_t ptr = sizeof(void *);
                size_t off_prot = 8 + ptr + ptr + 4 + (ptr == 8 ? 4 : 0) + ptr + 4 + (ptr == 8 ? 4 : 0) + ptr;
                wr32(dtls_cred4 + off_prot, 0x00020000u /* SP_PROT_DTLS1_2_CLIENT */);
                T_SECH dcred = {0}, dctx = {0};
                if (pAcqW(NULL, L"Microsoft Unified Security Protocol Provider", 2, NULL, dtls_cred4, NULL, NULL, &dcred, NULL) == 0) {
                    T_SECBUF dob = { 0, 2, NULL }; T_SECBD dod = { 0, 1, &dob };
                    ULONG dattr = 0;
                    if (pIscW(&dcred, NULL, L"dtls.example.com", 0x100 | 0x400 /* ALLOC|DATAGRAM */, 0, 0x10, NULL, 0, &dctx, &dod, &dattr, NULL) == 0x00090312) {
                        if (dob.pvBuffer) pFcb(dob.pvBuffer);
                        WORD dmtu = 1350, dgot = 0;
                        CHECK(pScaW(&dctx, 0x22 /* SECPKG_ATTR_DTLS_MTU */, &dmtu, sizeof dmtu) == 0, "DTLS SetContextAttributesW DTLS_MTU");
                        CHECK(pQcaW(&dctx, 0x22, &dgot) == 0 && dgot == 1350, "DTLS QueryContextAttributesW DTLS_MTU=%u", (unsigned)dgot);
                        pDelC(&dctx);
                    }
                    pFreeC(&dcred);
                }
            }
            pDelC(&ctx);
            pFreeC(&cred);
        }
    }

    /* 1d. NTLM MIC emitted with MsvAvFlags=2 even when Type 2 omits TargetInfo + server MIC reject */
    {
        WCHAR usr[] = L"bob", dom[] = L"DOM", pwd[] = L"Pass99!";
        T_AUTH_ID_W aid = { usr, 3, dom, 3, pwd, 7, 2 };
        T_SECH ccred = {0}, scred = {0}, cctx = {0}, sctx = {0};
        if (pAcqW(NULL, L"NTLM", 2, NULL, &aid, NULL, NULL, &ccred, NULL) == 0 &&
            pAcqW(NULL, L"NTLM", 1, NULL, &aid, NULL, NULL, &scred, NULL) == 0) {
            T_SECBUF ob = { 0, 2, NULL }; T_SECBD od = { 0, 1, &ob };
            ULONG attr = 0;
            if (pIscW(&ccred, NULL, L"HTTP/s", 0x100 | 0x1001C, 0, 0x10, NULL, 0, &cctx, &od, &attr, NULL) == 0x00090312 && ob.pvBuffer) {
                /* Server accepts Type 1 and produces 56-byte Type 2 (no TargetInfo) */
                BYTE t2[128];
                T_SECBUF sib = { ob.cbBuffer, 2, ob.pvBuffer }, sob = { sizeof t2, 2, t2 };
                T_SECBD sid = { 0, 1, &sib }, sod = { 0, 1, &sob };
                if (pAsc(&scred, NULL, &sid, 0x1001C, 0x10, &sctx, &sod, &attr, NULL) == 0x00090312 && sob.cbBuffer == 56) {
                    /* Strip loopback tag in Reserved[32..39] so client takes remote NTLMv2+MIC path with NO TargetInfo */
                    BYTE t2_rem[56]; memcpy(t2_rem, t2, 56);
                    memset(t2_rem + 32, 0, 8);
                    T_SECBUF ci2 = { 56, 2, t2_rem }, co3 = { 0, 2, NULL };
                    T_SECBD cid2 = { 0, 1, &ci2 }, cod3 = { 0, 1, &co3 };
                    LONG st = pIscW(&ccred, &cctx, L"HTTP/s", 0x100 | 0x1001C, 0, 0x10, &cid2, 0, &cctx, &cod3, &attr, NULL);
                    CHECK(st == 0 && co3.pvBuffer && co3.cbBuffer >= 88, "NTLM Type 3 without TargetInfo emits 88B+ MIC");
                    if (st == 0 && co3.pvBuffer && co3.cbBuffer >= 88) {
                        const BYTE *m3 = (const BYTE *)co3.pvBuffer;
                        DWORD nt_off = rd32(m3 + 24); WORD nt_len = rd16(m3 + 20);
                        int found_avf = 0;
                        if (nt_off + nt_len <= co3.cbBuffer && nt_len >= 48) {
                            const BYTE *av = m3 + nt_off + 44; size_t rem = nt_len - 44;
                            for (size_t p = 0; p + 4 <= rem;) {
                                WORD id = rd16(av + p), al = rd16(av + p + 2);
                                if (id == 0 || al > rem - p - 4) break;
                                if (id == 6 && al == 4 && (rd32(av + p + 4) & 2u)) found_avf = 1;
                                p += 4 + al;
                            }
                        }
                        CHECK(found_avf, "NTLM Type 3 without TargetInfo still emits MsvAvFlags=0x0002");
                        /* Server rejects Type 3 because MIC was computed over zeroed Reserved != server's Type 2 */
                        T_SECBUF si3 = { co3.cbBuffer, 2, co3.pvBuffer }, so3 = { sizeof t2, 2, t2 };
                        T_SECBD sid3 = { 0, 1, &si3 }, sod3 = { 0, 1, &so3 };
                        LONG sst = pAsc(&scred, &sctx, &sid3, 0x1001C, 0x10, &sctx, &sod3, &attr, NULL);
                        CHECK(sst == (LONG)0x8009030C, "NTLM server verifies MIC and rejects mismatch (st=0x%lx)", (unsigned long)sst);
                        pFcb(co3.pvBuffer);
                    }
                    pDelC(&sctx);
                }
                pFcb(ob.pvBuffer);
                pDelC(&cctx);
            }
            pFreeC(&scred);
            pFreeC(&ccred);
        }
    }

    /* 1e. NTLM anonymous-target preserves verbatim TargetInfo + 128-bit NtlmMinClientSec */
    {
        WCHAR usr[] = L"alice", dom[] = L"CORP", pwd[] = L"Secret123!";
        T_AUTH_ID_W aid = { usr, 5, dom, 4, pwd, 10, 2 };
        T_SECH cred = {0}, ctx = {0};
        if (pAcqW(NULL, L"NTLM", 2, NULL, &aid, NULL, NULL, &cred, NULL) == 0) {
            T_SECBUF ob = { 0, 2, NULL }; T_SECBD od = { 0, 1, &ob };
            ULONG attr = 0;
            /* Anonymous target (pszTargetName=NULL) + server TargetInfo without MsvAvFlags -> verbatim copy */
            if (pIscW(&cred, NULL, NULL, 0x100 | 0x1001C, 0, 0x10, NULL, 0, &ctx, &od, &attr, NULL) == 0x00090312) {
                if (ob.pvBuffer) pFcb(ob.pvBuffer);
                BYTE chg[72]; memset(chg, 0, sizeof chg);
                memcpy(chg, "NTLMSSP\0", 8); wr32(chg + 8, 2); wr32(chg + 20, 0xE28A8235u);
                for (int i = 0; i < 8; i++) chg[24 + i] = (BYTE)(0x31 + i);
                wr16(chg + 40, 16); wr16(chg + 42, 16); wr32(chg + 44, 56);
                wr16(chg + 56, 7); wr16(chg + 58, 8); wr32(chg + 60, 0xAABBCCDDu); wr32(chg + 64, 0x01DB0000u);
                T_SECBUF ib = { 72, 2, chg }; T_SECBD id = { 0, 1, &ib };
                ob.cbBuffer = 0; ob.pvBuffer = NULL;
                LONG st = pIscW(&cred, &ctx, NULL, 0x100 | 0x1001C, 0, 0x10, &id, 0, &ctx, &od, &attr, NULL);
                int verbatim_ok = 0;
                if (st == 0 && ob.pvBuffer) {
                    const BYTE *m3 = (const BYTE *)ob.pvBuffer;
                    DWORD nt_off = rd32(m3 + 24); WORD nt_len = rd16(m3 + 20);
                    if (nt_off + nt_len <= ob.cbBuffer && nt_len >= 16 + 28 + 16 + 4 &&
                        memcmp(m3 + nt_off + 16 + 28, chg + 56, 16) == 0)
                        verbatim_ok = 1;
                    pFcb(ob.pvBuffer);
                }
                CHECK(verbatim_ok, "NTLM anonymous-target preserves verbatim TargetInfo layout");
                pDelC(&ctx);
            }
            /* Server without 128-bit (0x82088215): req=0 succeeds but strips SIGN/SEAL; req=INTEGRITY rejected */
            BYTE t2_no128[56]; memset(t2_no128, 0, sizeof t2_no128);
            memcpy(t2_no128, "NTLMSSP\0", 8); wr32(t2_no128 + 8, 2); wr32(t2_no128 + 20, 0x82088215u);
            for (int i = 0; i < 8; i++) t2_no128[24 + i] = (BYTE)(i + 1);
            ob.cbBuffer = 0; ob.pvBuffer = NULL;
            if (pIscW(&cred, NULL, NULL, 0x100, 0, 0x10, NULL, 0, &ctx, &od, &attr, NULL) == 0x00090312) {
                if (ob.pvBuffer) pFcb(ob.pvBuffer);
                T_SECBUF ib = { 56, 2, t2_no128 }; T_SECBD id = { 0, 1, &ib };
                ob.cbBuffer = 0; ob.pvBuffer = NULL;
                LONG st2 = pIscW(&cred, &ctx, NULL, 0x100, 0, 0x10, &id, 0, &ctx, &od, &attr, NULL);
                if (ob.pvBuffer) pFcb(ob.pvBuffer);
                char txt[] = "hello"; BYTE sig[16] = {0};
                T_SECBUF eb[2] = { { 5, 1, txt }, { 16, 2, sig } }; T_SECBD ed = { 0, 2, eb };
                LONG est = pEnc(&ctx, 0, &ed, 0);
                CHECK(st2 == 0 && est == (LONG)0x80090302, "NTLM 0x82088215 (no 128-bit) req=0: st2=0x%lx enc=0x%lx",
                      (unsigned long)st2, (unsigned long)est);
                pDelC(&ctx);
            }
            ob.cbBuffer = 0; ob.pvBuffer = NULL;
            if (pIscW(&cred, NULL, NULL, 0x100 | 0x10000, 0, 0x10, NULL, 0, &ctx, &od, &attr, NULL) == 0x00090312) {
                if (ob.pvBuffer) pFcb(ob.pvBuffer);
                T_SECBUF ib = { 56, 2, t2_no128 }; T_SECBD id = { 0, 1, &ib };
                ob.cbBuffer = 0; ob.pvBuffer = NULL;
                LONG st3 = pIscW(&cred, &ctx, NULL, 0x100 | 0x10000, 0, 0x10, &id, 0, &ctx, &od, &attr, NULL);
                if (ob.pvBuffer) pFcb(ob.pvBuffer);
                CHECK(st3 == (LONG)0x80090302, "NTLM 0x82088215 (no 128-bit) req=INTEGRITY rejected (st=0x%lx)", (unsigned long)st3);
                pDelC(&ctx);
            }
            pFreeC(&cred);
        }
    }
}

/* ==================================================================
 * 2. rpcproxy: /Oicf TableVersion=1 synthesized stubless proxy/stub
 * ================================================================== */
static const GUID IID_ITestOicf = { 0x1440A001, 0x1234, 0x5678, { 0xAA,0xBB,0xCC,0xDD,0x11,0x22,0x33,0x44 } };
static const GUID IID_IPSFactoryBuf_T = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const GUID IID_IRpcChanBuf_T   = { 0xD5F56B60, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };

typedef struct { const void *lpVtbl; LONG refs; IRpcStubBuffer *stub; } MemChan;
static HRESULT WINAPI mc_qi(IRpcChannelBuffer *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRpcChanBuf_T)) {
        *ppv = This; ((MemChan *)This)->refs++; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mc_ar(IRpcChannelBuffer *This) { return (ULONG)InterlockedIncrement(&((MemChan *)This)->refs); }
static ULONG WINAPI mc_rl(IRpcChannelBuffer *This) { return (ULONG)InterlockedDecrement(&((MemChan *)This)->refs); }
static HRESULT WINAPI mc_getbuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *m, REFIID riid)
{
    (void)This; (void)riid;
    m->Buffer = CoTaskMemAlloc(m->cbBuffer ? m->cbBuffer : 8);
    return m->Buffer ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI mc_sendrecv(IRpcChannelBuffer *This, RPCOLEMESSAGE *m, ULONG *st)
{
    MemChan *c = (MemChan *)This;
    void *req = m->Buffer;
    HRESULT hr = IRpcStubBuffer_Invoke(c->stub, m, This);
    if (m->Buffer != req) CoTaskMemFree(req);
    if (st) *st = (ULONG)hr;
    return hr;
}
static HRESULT WINAPI mc_freebuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *m)
{
    (void)This;
    if (m->Buffer) { CoTaskMemFree(m->Buffer); m->Buffer = NULL; }
    return S_OK;
}
static HRESULT WINAPI mc_getdest(IRpcChannelBuffer *This, DWORD *ctx, void **pv)
{
    (void)This; if (ctx) *ctx = MSHCTX_INPROC; if (pv) *pv = NULL; return S_OK;
}
static HRESULT WINAPI mc_isconn(IRpcChannelBuffer *This) { (void)This; return S_OK; }
static const IRpcChannelBufferVtbl g_mc_vtbl = { mc_qi, mc_ar, mc_rl, mc_getbuf, mc_sendrecv, mc_freebuf, mc_getdest, mc_isconn };

typedef struct ITestOicf_s ITestOicf;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITestOicf *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ITestOicf *);
    ULONG (WINAPI *Release)(ITestOicf *);
    HRESULT (WINAPI *Add)(ITestOicf *, LONG a, LONG b, LONG *out);
} ITestOicfVtbl;
struct ITestOicf_s { const ITestOicfVtbl *lpVtbl; LONG refs; };

static HRESULT WINAPI to_qi(ITestOicf *This, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ITestOicf)) { *o = This; This->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI to_ar(ITestOicf *This) { return (ULONG)InterlockedIncrement(&This->refs); }
static ULONG WINAPI to_rl(ITestOicf *This) { return (ULONG)InterlockedDecrement(&This->refs); }
static HRESULT WINAPI to_add(ITestOicf *This, LONG a, LONG b, LONG *out) { (void)This; *out = a + b; return S_OK; }
static const ITestOicfVtbl g_to_vtbl = { to_qi, to_ar, to_rl, to_add };

/* Minimal /Oicf proc format string for: HRESULT Add([in] LONG a, [in] LONG b, [out] LONG *out) */
#ifdef _WIN64
#define OICF_STACK 40, 0
#define OICF_OFF1 8, 0
#define OICF_OFF2 16, 0
#define OICF_OFF3 24, 0
#define OICF_OFFR 32, 0
#else
#define OICF_STACK 20, 0
#define OICF_OFF1 4, 0
#define OICF_OFF2 8, 0
#define OICF_OFF3 12, 0
#define OICF_OFFR 16, 0
#endif
static const BYTE g_oicf_proc[] = {
    0x33, 0x6C,       /* FC_AUTO_HANDLE, Oi_OBJECT|Oi_HAS_RPCFLAGS|Oi_USE_NEW_INIT_ROUTINES (0x04|0x08|0x60) */
    0x00, 0x00, 0x00, 0x00, /* RpcFlags */
    0x03, 0x00,       /* ProcNum = 3 */
    OICF_STACK,       /* StackSize */
    0x08, 0x00,       /* ClientBufferSize */
    0x08, 0x00,       /* ServerBufferSize */
    0x04,             /* Oi2Flags: HasReturn */
    0x04,             /* NumberParams = 4 (a, b, *out, retval HR) */
    /* Param 0: [in] LONG a */
    0x48, 0x00, OICF_OFF1, 0x08, 0x00,
    /* Param 1: [in] LONG b */
    0x48, 0x00, OICF_OFF2, 0x08, 0x00,
    /* Param 2: [out, ref] LONG *out (P_OUT|P_BASE|P_SIMPLEREF = 0x0150) */
    0x50, 0x01, OICF_OFF3, 0x08, 0x00,
    /* Param 3: [out, return] HRESULT (P_OUT|P_RETURN|P_BASE = 0x0070) */
    0x70, 0x00, OICF_OFFR, 0x08, 0x00,
};
static const BYTE g_oicf_types[] = { 0x00, 0x00 };
static const unsigned short g_oicf_offsets[4] = { 0, 0, 0, 0 };

typedef struct { const GUID *piid; void *methods[4]; } T_ProxyVtblV1;
typedef struct { const GUID *piid; const void *pServerInfo; ULONG DispatchTableCount; const void *pDispatchTable; } T_StubHdr;
typedef struct { T_StubHdr header; void *Vtbl[10]; } T_StubVtbl;
typedef struct {
    void *const *pProxyVtblList;
    T_StubVtbl *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    void *pIIDLookupRtn;
    USHORT TableSize, TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR f2, f3, f4;
} T_ProxyFileInfo;
typedef struct { const void *lpVtbl; LONG RefCount; const T_ProxyFileInfo **pProxyFileList; LONG Filler1; } T_CStdPSF;

static T_CStdPSF g_oicf_factory;
static ULONG WINAPI oicf_stub_release(IRpcStubBuffer *This)
{
    typedef ULONG (WINAPI *rel_t)(IRpcStubBuffer *, IPSFactoryBuffer *);
    HMODULE h = GetModuleHandleA("rpcrt4.dll");
    return ((rel_t)(void *)GetProcAddress(h, "NdrCStdStubBuffer_Release"))(This, (IPSFactoryBuffer *)&g_oicf_factory);
}

static void test_rpcproxy_oicf(void)
{
    HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hRpc != NULL, "LoadLibrary(rpcrt4.dll)");
    if (!hRpc) return;
    typedef HRESULT (WINAPI *ndgco_t)(const GUID *, const GUID *, void **, const T_ProxyFileInfo **, const GUID *, T_CStdPSF *);
    ndgco_t pNdrDllGco = (ndgco_t)(void *)GetProcAddress(hRpc, "NdrDllGetClassObject");
    void *pNdrStubCall2 = (void *)GetProcAddress(hRpc, "NdrStubCall2");
    void *pNdrAlloc = (void *)GetProcAddress(hRpc, "NdrOleAllocate");
    void *pNdrFree = (void *)GetProcAddress(hRpc, "NdrOleFree");
    CHECK(pNdrDllGco && pNdrStubCall2 && pNdrAlloc && pNdrFree, "rpcrt4 NDR exports resolved");

    MIDL_STUB_DESC sdesc;
    memset(&sdesc, 0, sizeof sdesc);
    sdesc.pfnAllocate = (void *(WINAPI *)(size_t))pNdrAlloc;
    sdesc.pfnFree = (void (WINAPI *)(void *))pNdrFree;
    sdesc.pFormatTypes = g_oicf_types;
    sdesc.Version = 0x50002;
    sdesc.MIDLVersion = 0x801026E;

    MIDL_SERVER_INFO sinfo;
    memset(&sinfo, 0, sizeof sinfo);
    sinfo.pStubDesc = &sdesc;
    sinfo.ProcString = g_oicf_proc;
    sinfo.FmtStringOffset = g_oicf_offsets;

    static void *disp_tbl[4];
    disp_tbl[0] = disp_tbl[1] = disp_tbl[2] = NULL;
    disp_tbl[3] = pNdrStubCall2;

    /* TableVersion = 1 proxy vtable (no pStublessProxyInfo prefix) with -1 stubless slot 3 */
    T_ProxyVtblV1 pvt;
    memset(&pvt, 0, sizeof pvt);
    pvt.piid = &IID_ITestOicf;
    pvt.methods[3] = (void *)(INT_PTR)-1;

    T_StubVtbl svt;
    memset(&svt, 0, sizeof svt);
    svt.header.piid = &IID_ITestOicf;
    svt.header.pServerInfo = &sinfo;
    svt.header.DispatchTableCount = 4;
    svt.header.pDispatchTable = disp_tbl;
    svt.Vtbl[0] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_QueryInterface");
    svt.Vtbl[1] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_AddRef");
    svt.Vtbl[2] = (void *)oicf_stub_release;
    svt.Vtbl[3] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_Connect");
    svt.Vtbl[4] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_Disconnect");
    svt.Vtbl[5] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_Invoke");
    svt.Vtbl[6] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_IsIIDSupported");
    svt.Vtbl[7] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_CountRefs");
    svt.Vtbl[8] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_DebugServerQueryInterface");
    svt.Vtbl[9] = (void *)GetProcAddress(hRpc, "CStdStubBuffer_DebugServerRelease");

    void *pvlist[1] = { &pvt };
    T_StubVtbl *svlist[1] = { &svt };
    const char *names[1] = { "ITestOicf" };
    T_ProxyFileInfo pfi;
    memset(&pfi, 0, sizeof pfi);
    pfi.pProxyVtblList = pvlist;
    pfi.pStubVtblList = svlist;
    pfi.pNamesArray = names;
    pfi.TableSize = 1;
    pfi.TableVersion = 1; /* no pStublessProxyInfo -> requires synthesis from pServerInfo */
    const T_ProxyFileInfo *pfilist[2] = { &pfi, NULL };
    memset(&g_oicf_factory, 0, sizeof g_oicf_factory);

    IPSFactoryBuffer *psf = NULL;
    HRESULT hr = pNdrDllGco(&IID_ITestOicf, &IID_IPSFactoryBuf_T, (void **)&psf, pfilist, &IID_ITestOicf, &g_oicf_factory);
    CHECK(hr == S_OK && psf != NULL, "NdrDllGetClassObject hr=0x%lx", (unsigned long)hr);
    if (psf) {
        ITestOicf srv = { &g_to_vtbl, 1 };
        IRpcStubBuffer *stub = NULL;
        IRpcProxyBuffer *pbuf = NULL;
        ITestOicf *proxy = NULL;
        CHECK(IPSFactoryBuffer_CreateStub(psf, &IID_ITestOicf, (IUnknown *)&srv, &stub) == S_OK && stub, "rpcproxy CreateStub");
        CHECK(IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_ITestOicf, &pbuf, (void **)&proxy) == S_OK && pbuf && proxy, "rpcproxy CreateProxy");
        if (stub && pbuf && proxy) {
            MemChan ch = { &g_mc_vtbl, 1, stub };
            CHECK(IRpcProxyBuffer_Connect(pbuf, (IRpcChannelBuffer *)&ch) == S_OK, "rpcproxy Connect");
            LONG sum = 0;
            hr = proxy->lpVtbl->Add(proxy, 17, 25, &sum);
            CHECK(hr == S_OK && sum == 42, "rpcproxy /Oicf TableVersion=1 Add(17,25) hr=0x%lx sum=%ld", (unsigned long)hr, (long)sum);
            IRpcProxyBuffer_Disconnect(pbuf);
        }
        if (proxy) proxy->lpVtbl->Release(proxy);
        if (pbuf) IRpcProxyBuffer_Release(pbuf);
        if (stub) { IRpcStubBuffer_Disconnect(stub); IRpcStubBuffer_Release(stub); }
        IPSFactoryBuffer_Release(psf);
    }
}

/* ==================================================================
 * 3. oleaut32_typelib: CLSID_PSOAInterface / CLSID_PSDispatch
 * ================================================================== */
static const GUID kCLSID_PSDispatch    = { 0x00020420, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kCLSID_PSOAInterface = { 0x00020424, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };

typedef struct { const IDispatchVtbl *lpVtbl; LONG refs; } MockDisp;
static HRESULT WINAPI md_qi(IDispatch *This, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { *o = This; ((MockDisp *)This)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md_ar(IDispatch *This) { return (ULONG)InterlockedIncrement(&((MockDisp *)This)->refs); }
static ULONG WINAPI md_rl(IDispatch *This) { return (ULONG)InterlockedDecrement(&((MockDisp *)This)->refs); }
static HRESULT WINAPI md_gtic(IDispatch *This, UINT *pct) { (void)This; *pct = 7; return S_OK; }
static HRESULT WINAPI md_gti(IDispatch *This, UINT i, LCID l, ITypeInfo **pp) { (void)This; (void)i; (void)l; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI md_gids(IDispatch *This, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)This; (void)r; (void)l;
    for (UINT i = 0; i < c; i++)
        ids[i] = (names[i] && wcscmp(names[i], L"Echo") == 0) ? 42 : (names[i] == NULL ? 777 : DISPID_UNKNOWN);
    return (c && ids[0] == 42) ? S_OK : DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI md_inv(IDispatch *This, DISPID id, REFIID r, LCID l, WORD fl, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)This; (void)r; (void)l; (void)fl; (void)ei; (void)ae;
    if (id != 42 || !dp || dp->cArgs != 2) return DISP_E_MEMBERNOTFOUND;
    /* Args in reverse order: rgvarg[0] = int, rgvarg[1] = bstr */
    LONG n = (V_VT(&dp->rgvarg[0]) == VT_I4) ? V_I4(&dp->rgvarg[0]) : -1;
    BSTR s = (V_VT(&dp->rgvarg[1]) == VT_BSTR) ? V_BSTR(&dp->rgvarg[1]) : L"?";
    if (res) {
        WCHAR buf[64];
        swprintf(buf, 64, L"%ls:%ld", s, (long)n);
        V_VT(res) = VT_BSTR;
        V_BSTR(res) = SysAllocString(buf);
    }
    return S_OK;
}
static const IDispatchVtbl g_md_vtbl = { md_qi, md_ar, md_rl, md_gtic, md_gti, md_gids, md_inv };

static jmp_buf g_psoa_jb;
static volatile DWORD g_psoa_exc = 0;
static volatile LONG g_psoa_armed = 0;
static LONG CALLBACK psoa_rpc_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_psoa_armed && (c == 1783u || c == 1734u || c == 1733u || c == 1780u)) {
        g_psoa_armed = 0;
        g_psoa_exc = c;
        longjmp(g_psoa_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_psoa_psdispatch(void)
{
    const GUID *clsids[2] = { &kCLSID_PSDispatch, &kCLSID_PSOAInterface };
    for (int ci = 0; ci < 2; ci++) {
        IPSFactoryBuffer *psf = NULL;
        HRESULT hr = CoGetClassObject(clsids[ci], CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuf_T, (void **)&psf);
        CHECK(hr == S_OK && psf != NULL, "CoGetClassObject PSOA/PSDispatch[%d] hr=0x%lx", ci, (unsigned long)hr);
        if (!psf) continue;

        MockDisp srv = { &g_md_vtbl, 1 };
        IRpcStubBuffer *stub = NULL;
        IRpcProxyBuffer *pbuf = NULL;
        IDispatch *disp = NULL;
        hr = IPSFactoryBuffer_CreateStub(psf, &IID_IDispatch, (IUnknown *)&srv, &stub);
        CHECK(hr == S_OK && stub != NULL, "PSOA[%d] CreateStub hr=0x%lx", ci, (unsigned long)hr);
        hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IDispatch, &pbuf, (void **)&disp);
        CHECK(hr == S_OK && pbuf != NULL && disp != NULL, "PSOA[%d] CreateProxy hr=0x%lx", ci, (unsigned long)hr);
        if (stub && pbuf && disp) {
            MemChan ch = { &g_mc_vtbl, 1, stub };
            CHECK(IRpcProxyBuffer_Connect(pbuf, (IRpcChannelBuffer *)&ch) == S_OK, "PSOA[%d] Connect", ci);
            UINT cnt = 0;
            hr = IDispatch_GetTypeInfoCount(disp, &cnt);
            CHECK(hr == S_OK && cnt == 7, "PSOA[%d] GetTypeInfoCount hr=0x%lx cnt=%u", ci, (unsigned long)hr, cnt);
            LPOLESTR nms[2] = { (LPOLESTR)L"Echo", NULL };
            DISPID dids[2] = { 0, 0 };
            hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, nms, 2, 0, dids);
            CHECK(hr == S_OK && dids[0] == 42 && dids[1] == 777, "PSOA[%d] GetIDsOfNames (+NULL name) hr=0x%lx ids=%ld,%ld", ci, (unsigned long)hr, (long)dids[0], (long)dids[1]);
            /* Crafted MS-OAUT NDR Invoke message with wireVARIANT SAFEARRAY elem_vt=VT_UI1 but mismatched FADF_VARIANT must raise RPC_X_BAD_STUB_DATA/INVALID_TAG */
            if (ci == 0) {
                /* Start from a valid marshaled VT_ARRAY|VT_UI1 VARIANT and corrupt fFeatures to FADF_VARIANT (0x0800) */
                SAFEARRAYBOUND sab = { 1, 0 };
                SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &sab);
                VARIANT va; VariantInit(&va); V_VT(&va) = VT_ARRAY | VT_UI1; V_ARRAY(&va) = sa;
                ULONG ufl = MAKELONG(MSHCTX_INPROC, 0);
                ULONG vsz = VARIANT_UserSize(&ufl, 0, &va);
                BYTE bad_sa[512];
                memset(bad_sa, 0, sizeof bad_sa);
                size_t bp = 0;
                wr32(bad_sa + bp, 42); bp += 4;        /* dispId */
                bp += 16;                              /* IID_NULL */
                wr32(bad_sa + bp, 0); bp += 4;         /* lcid */
                wr32(bad_sa + bp, DISPATCH_METHOD | 0x000E0000u); bp += 4; /* dwFlags */
                wr32(bad_sa + bp, 0x00020000u); bp += 4; /* rgvarg ptr */
                wr32(bad_sa + bp, 0); bp += 4;         /* rgnamed ptr */
                wr32(bad_sa + bp, 1); bp += 4;         /* cArgs = 1 */
                wr32(bad_sa + bp, 0); bp += 4;         /* cNamedArgs = 0 */
                wr32(bad_sa + bp, 1); bp += 4;         /* rgvarg max_count = 1 (now bp=48, 8B-aligned!) */
                if (sa && vsz > 0 && bp + vsz + 16 <= sizeof bad_sa) {
                    BYTE *vend = VARIANT_UserMarshal(&ufl, bad_sa + bp, &va);
                    /* Corrupt wireSAFEARRAY::sfType (offset +44 inside wireVARIANT) to invalid tag 0x0800 */
                    if (bad_sa + bp + 48 <= vend) wr32(bad_sa + bp + 44, 0x0800u);
                    bp = (size_t)(vend - bad_sa);
                    bp = (bp + 3u) & ~3u;
                    wr32(bad_sa + bp, 0); bp += 4; /* cVarRef */
                    wr32(bad_sa + bp, 0); bp += 4; /* rgVarRefIdx max */
                    wr32(bad_sa + bp, 0); bp += 4; /* rgVarRef max */
                }
                VariantClear(&va);
                RPCOLEMESSAGE bad_msg;
                memset(&bad_msg, 0, sizeof bad_msg);
                bad_msg.Buffer = bad_sa;
                bad_msg.cbBuffer = (ULONG)bp;
                bad_msg.iMethod = 6;
                PVOID vh = AddVectoredExceptionHandler(1, psoa_rpc_veh);
                g_psoa_exc = 0;
                HRESULT bhr = S_OK;
                if (setjmp(g_psoa_jb) == 0) {
                    g_psoa_armed = 1;
                    bhr = IRpcStubBuffer_Invoke(stub, &bad_msg, (IRpcChannelBuffer *)&ch);
                    g_psoa_armed = 0;
                }
                if (vh) RemoveVectoredExceptionHandler(vh);
                CHECK(g_psoa_exc == 1783u || g_psoa_exc == 1734u || g_psoa_exc == 1733u || FAILED(bhr),
                      "PSOA stub rejects corrupt SAFEARRAY NDR msg exc=%lu hr=0x%lx", (unsigned long)g_psoa_exc, (unsigned long)bhr);
            }
            VARIANT args[2], res;
            VariantInit(&args[0]); VariantInit(&args[1]); VariantInit(&res);
            V_VT(&args[0]) = VT_I4; V_I4(&args[0]) = 99;
            V_VT(&args[1]) = VT_BSTR; V_BSTR(&args[1]) = SysAllocString(L"hello");
            DISPPARAMS dp = { args, NULL, 2, 0 };
            hr = IDispatch_Invoke(disp, 42, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK && V_VT(&res) == VT_BSTR && V_BSTR(&res) && wcscmp(V_BSTR(&res), L"hello:99") == 0,
                  "PSOA[%d] Invoke round-trip hr=0x%lx vt=%u", ci, (unsigned long)hr, (unsigned)V_VT(&res));
            VariantClear(&args[1]); VariantClear(&res);
            IRpcProxyBuffer_Disconnect(pbuf);
            CHECK(IDispatch_GetTypeInfoCount(disp, &cnt) == (HRESULT)0x80010108, "PSOA[%d] Disconnected -> RPC_E_DISCONNECTED", ci);
        }
        if (disp) IDispatch_Release(disp);
        if (pbuf) IRpcProxyBuffer_Release(pbuf);
        if (stub) { IRpcStubBuffer_Disconnect(stub); IRpcStubBuffer_Release(stub); }
        IPSFactoryBuffer_Release(psf);
    }
}

/* ==================================================================
 * 4. wimgapi.dll
 * ================================================================== */
static int g_wim_cb_hits = 0;
static DWORD WINAPI wim_test_cb(DWORD msg_id, WPARAM wp, LPARAM lp, void *ud)
{
    (void)wp; (void)lp; (void)ud;
    if (msg_id == 0x9402u || msg_id == 0x9403u) g_wim_cb_hits++;
    return 0;
}
static int g_wim_enum_cnt = 0;
static HRESULT WINAPI wim_enum_cb(void *fd, void *ef, void *ud)
{
    (void)fd; (void)ef; (void)ud;
    g_wim_enum_cnt++;
    return S_OK;
}
static BOOL write_all_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}
static BOOL read_verify_w(const WCHAR *path, const void *exp, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    BYTE buf[512];
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, sizeof buf, &rd, NULL) && rd == len && memcmp(buf, exp, len) == 0;
    CloseHandle(h);
    return ok;
}

static void test_wimgapi(void)
{
    HMODULE hWim = LoadLibraryA("wimgapi.dll");
    CHECK(hWim != NULL, "LoadLibrary(wimgapi.dll)");
    if (!hWim) return;

    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    typedef BOOL (WINAPI *stp_t)(HANDLE, const WCHAR *);
    typedef DWORD (WINAPI *rmc_t)(HANDLE, void *, void *);
    typedef HANDLE (WINAPI *cap_t)(HANDLE, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *load_t)(HANDLE, DWORD);
    typedef DWORD (WINAPI *gic_t)(HANDLE);
    typedef BOOL (WINAPI *gii_t)(HANDLE, void **, DWORD *);
    typedef BOOL (WINAPI *sii_t)(HANDLE, void *, DWORD);
    typedef BOOL (WINAPI *app_t)(HANDLE, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *ext_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *exp_t)(HANDLE, HANDLE, DWORD);
    typedef BOOL (WINAPI *spl_t)(HANDLE, const WCHAR *, int64_t *, DWORD);
    typedef BOOL (WINAPI *enm_t)(HANDLE, void *, void *, void *);
    typedef HANDLE (WINAPI *cif_t)(HANDLE, const WCHAR *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *rif_t)(HANDLE, void *, DWORD, DWORD *, void *);

    cf_t pCreate = (cf_t)(void *)GetProcAddress(hWim, "WIMCreateFile");
    ch_t pClose = (ch_t)(void *)GetProcAddress(hWim, "WIMCloseHandle");
    stp_t pSetTmp = (stp_t)(void *)GetProcAddress(hWim, "WIMSetTemporaryPath");
    rmc_t pRegCb = (rmc_t)(void *)GetProcAddress(hWim, "WIMRegisterMessageCallback");
    cap_t pCap = (cap_t)(void *)GetProcAddress(hWim, "WIMCaptureImage");
    load_t pLoad = (load_t)(void *)GetProcAddress(hWim, "WIMLoadImage");
    gic_t pCount = (gic_t)(void *)GetProcAddress(hWim, "WIMGetImageCount");
    gii_t pGetInfo = (gii_t)(void *)GetProcAddress(hWim, "WIMGetImageInformation");
    sii_t pSetInfo = (sii_t)(void *)GetProcAddress(hWim, "WIMSetImageInformation");
    app_t pApply = (app_t)(void *)GetProcAddress(hWim, "WIMApplyImage");
    ext_t pExtract = (ext_t)(void *)GetProcAddress(hWim, "WIMExtractImagePath");
    exp_t pExport = (exp_t)(void *)GetProcAddress(hWim, "WIMExportImage");
    spl_t pSplit = (spl_t)(void *)GetProcAddress(hWim, "WIMSplitFile");
    enm_t pEnum = (enm_t)(void *)GetProcAddress(hWim, "WIMEnumImageFiles");
    cif_t pCreateImgFile = (cif_t)(void *)GetProcAddress(hWim, "WIMCreateImageFile");
    rif_t pReadImgFile = (rif_t)(void *)GetProcAddress(hWim, "WIMReadImageFile");
    CHECK(pCreate && pClose && pSetTmp && pRegCb && pCap && pLoad && pCount && pGetInfo && pSetInfo && pApply && pExtract && pExport && pSplit && pEnum && pCreateImgFile && pReadImgFile,
          "wimgapi exports resolved");

    WCHAR tmp[MAX_PATH], src_dir[MAX_PATH], sub_dir[MAX_PATH], dst_dir[MAX_PATH];
    WCHAR wim_f[MAX_PATH], wim2_f[MAX_PATH], swm_f[MAX_PATH], ext_f[MAX_PATH], p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    swprintf(src_dir, MAX_PATH, L"%lswim_src_%lu", tmp, (unsigned long)pid);
    swprintf(sub_dir, MAX_PATH, L"%ls\\sub", src_dir);
    swprintf(dst_dir, MAX_PATH, L"%lswim_dst_%lu", tmp, (unsigned long)pid);
    swprintf(wim_f, MAX_PATH, L"%lswim_test_%lu.wim", tmp, (unsigned long)pid);
    swprintf(wim2_f, MAX_PATH, L"%lswim_exp_%lu.wim", tmp, (unsigned long)pid);
    swprintf(swm_f, MAX_PATH, L"%lswim_spl_%lu.swm", tmp, (unsigned long)pid);
    swprintf(ext_f, MAX_PATH, L"%lswim_ext_%lu.bin", tmp, (unsigned long)pid);

    CreateDirectoryW(src_dir, NULL);
    CreateDirectoryW(sub_dir, NULL);
    const char *d1 = "Hello WIM archive! Repeated text repeated text repeated text repeated text 1234567890!";
    const char *d2 = "Nested WIM binary payload 0123456789ABCDEF";
    swprintf(p1, MAX_PATH, L"%ls\\hello.txt", src_dir);
    swprintf(p2, MAX_PATH, L"%ls\\nested.bin", sub_dir);
    swprintf(p3, MAX_PATH, L"%ls\\dup.txt", src_dir);
    CHECK(write_all_w(p1, d1, (DWORD)strlen(d1)) && write_all_w(p2, d2, (DWORD)strlen(d2)) && write_all_w(p3, d1, (DWORD)strlen(d1)),
          "wimgapi source files created");

    DWORD cres = 99;
    HANDLE hw = pCreate(wim_f, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, 1 /* XPRESS */, &cres);
    CHECK(hw != NULL && cres == 0, "WIMCreateFile XPRESS CREATE_ALWAYS");
    if (hw) {
        CHECK(pSetTmp(hw, tmp), "WIMSetTemporaryPath");
        g_wim_cb_hits = 0;
        CHECK(pRegCb(hw, (void *)wim_test_cb, NULL) != 0xFFFFFFFFu, "WIMRegisterMessageCallback");
        HANDLE himg = pCap(hw, src_dir, 0);
        CHECK(himg != NULL, "WIMCaptureImage err=%lu", (unsigned long)GetLastError());
        CHECK(g_wim_cb_hits >= 3, "WIMCaptureImage fired message callback (%d hits)", g_wim_cb_hits);
        CHECK(pCount(hw) == 1, "WIMGetImageCount == 1");
        if (himg) {
            void *xml = NULL; DWORD xsz = 0;
            CHECK(pGetInfo(himg, &xml, &xsz) && xml && xsz >= 20 && wcsstr((const WCHAR *)xml, L"IMAGE") != NULL,
                  "WIMGetImageInformation on image handle");
            if (xml) LocalFree(xml);
            const WCHAR custom_xml[] = L"<IMAGE INDEX=\"1\"><NAME>CustomWim</NAME></IMAGE>";
            CHECK(pSetInfo(himg, (void *)custom_xml, (DWORD)sizeof custom_xml), "WIMSetImageInformation");
            pClose(himg);
        }
        pClose(hw);

        /* Reopen OPEN_EXISTING, LoadImage, Enum, Apply, Extract, Export, Split */
        hw = pCreate(wim_f, GENERIC_READ, OPEN_EXISTING, 0, 0, &cres);
        CHECK(hw != NULL && cres == 1 && pCount(hw) == 1, "WIMCreateFile reopen OPEN_EXISTING count=%lu", hw ? (unsigned long)pCount(hw) : 0);
        if (hw) {
            void *xml = NULL; DWORD xsz = 0;
            CHECK(pGetInfo(hw, &xml, &xsz) && xml && wcsstr((const WCHAR *)xml, L"CustomWim") != NULL,
                  "WIMGetImageInformation persisted CustomWim");
            if (xml) LocalFree(xml);

            HANDLE himg = pLoad(hw, 1);
            CHECK(himg != NULL, "WIMLoadImage(1) err=%lu", (unsigned long)GetLastError());
            if (himg) {
                g_wim_enum_cnt = 0;
                CHECK(pEnum(himg, NULL, (void *)wim_enum_cb, NULL) && g_wim_enum_cnt >= 4, "WIMEnumImageFiles cnt=%d", g_wim_enum_cnt);
                CHECK(pApply(himg, dst_dir, 0), "WIMApplyImage err=%lu", (unsigned long)GetLastError());
                WCHAR dp1[MAX_PATH], dp2[MAX_PATH], dp3[MAX_PATH];
                swprintf(dp1, MAX_PATH, L"%ls\\hello.txt", dst_dir);
                swprintf(dp2, MAX_PATH, L"%ls\\sub\\nested.bin", dst_dir);
                swprintf(dp3, MAX_PATH, L"%ls\\dup.txt", dst_dir);
                CHECK(read_verify_w(dp1, d1, (DWORD)strlen(d1)), "WIMApplyImage hello.txt exact match");
                CHECK(read_verify_w(dp2, d2, (DWORD)strlen(d2)), "WIMApplyImage sub\\nested.bin exact match");
                CHECK(read_verify_w(dp3, d1, (DWORD)strlen(d1)), "WIMApplyImage dup.txt exact match");

                CHECK(pExtract(himg, L"sub\\nested.bin", ext_f, 0), "WIMExtractImagePath err=%lu", (unsigned long)GetLastError());
                CHECK(read_verify_w(ext_f, d2, (DWORD)strlen(d2)), "WIMExtractImagePath content match");

                /* WIMCreateImageFile returns HANDLE -> WIMReadImageFile streams exact bytes */
                HANDLE hif = pCreateImgFile(himg, L"sub\\nested.bin", GENERIC_READ, OPEN_EXISTING, 0);
                CHECK(hif != NULL && hif != (HANDLE)(INT_PTR)1, "WIMCreateImageFile returns valid HANDLE");
                if (hif) {
                    char rbuf[128]; DWORD got = 0, got2 = 99;
                    CHECK(pReadImgFile(hif, rbuf, sizeof rbuf, &got, NULL) && got == (DWORD)strlen(d2) && memcmp(rbuf, d2, got) == 0,
                          "WIMReadImageFile reads exact payload (got=%lu)", (unsigned long)got);
                    CHECK(pReadImgFile(hif, rbuf, sizeof rbuf, &got2, NULL) && got2 == 0, "WIMReadImageFile EOF returns 0");
                    CHECK(pClose(hif), "WIMCloseHandle(IMGFILE_H)");
                }

                HANDLE hw2 = pCreate(wim2_f, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, 0, NULL);
                CHECK(hw2 != NULL && pExport(himg, hw2, 0) && pCount(hw2) == 1, "WIMExportImage count=1");
                if (hw2) pClose(hw2);
                pClose(himg);
                DeleteFileW(dp1); DeleteFileW(dp2); DeleteFileW(dp3);
                WCHAR dsub[MAX_PATH]; swprintf(dsub, MAX_PATH, L"%ls\\sub", dst_dir);
                RemoveDirectoryW(dsub); RemoveDirectoryW(dst_dir);
            }
            int64_t ps = 1024 * 1024;
            CHECK(pSplit(hw, swm_f, &ps, 0) && GetFileAttributesW(swm_f) != INVALID_FILE_ATTRIBUTES,
                  "WIMSplitFile err=%lu", (unsigned long)GetLastError());
            pClose(hw);
        }

        /* Reopen RW and append a 2nd image: existing CustomWim XML for image 1 must be preserved */
        hw = pCreate(wim_f, GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING, 0, 0, &cres);
        if (hw) {
            HANDLE himg2 = pCap(hw, src_dir, 0);
            CHECK(himg2 != NULL && pCount(hw) == 2, "WIMCaptureImage append 2nd image count=%lu", (unsigned long)pCount(hw));
            if (himg2) pClose(himg2);
            void *xml2 = NULL; DWORD xsz2 = 0;
            CHECK(pGetInfo(hw, &xml2, &xsz2) && xml2 && wcsstr((const WCHAR *)xml2, L"CustomWim") != NULL,
                  "Reopen+append preserves prior image XML");
            if (xml2) LocalFree(xml2);
            pClose(hw);
        }

        /* Craft a malicious WIM with ".." traversal DIRENTRY and confirm WIMLoadImage rejects it */
        WCHAR bad_wim[MAX_PATH];
        swprintf(bad_wim, MAX_PATH, L"%lswim_trav_%lu.wim", tmp, (unsigned long)pid);
        {
            BYTE buf[1024];
            memset(buf, 0, sizeof buf);
            memcpy(buf, "MSWIM\0\0\0", 8);
            wr32(buf + 8, 208); wr32(buf + 12, 0x00010D00u); wr32(buf + 16, 0x00000002u);
            wr32(buf + 20, 32768);
            wr16(buf + 40, 1); wr16(buf + 42, 1); wr32(buf + 44, 1); /* dwImageCount = 1 */
            /* Metadata at offset 208 (uncompressed): 8B sec_len=0 + root(112B) + child ".."(112B) + 8B end = 240B */
            size_t moff = 208;
            size_t root_off = 8, child_off = 8 + 112;
            wr32(buf + moff + root_off, 112); /* root liLength */
            wr32(buf + moff + root_off + 8, 0x10); /* DIR */
            wr32(buf + moff + root_off + 16, (DWORD)child_off); /* liSubdirOffset */
            wr32(buf + moff + child_off, 112); /* child liLength */
            wr32(buf + moff + child_off + 8, 0x20); /* FILE */
            wr16(buf + moff + child_off + 100, 4); /* wFileNameLength = 2 WCHARs ("..") */
            wr16(buf + moff + child_off + 102, '.'); wr16(buf + moff + child_off + 104, '.');
            size_t mlen = 240;
            /* Lookup table (1 x 50B entry) at offset 208 + 240 = 448 */
            size_t loff = moff + mlen;
            buf[loff + 0] = (BYTE)mlen; buf[loff + 7] = 0x02 /* WIM_RESHDR_METADATA */;
            wr32(buf + loff + 8, (DWORD)moff); wr32(buf + loff + 16, (DWORD)mlen);
            wr16(buf + loff + 24, 1); wr32(buf + loff + 26, 1);
            /* Header rhOffsetTable at byte 48: Size=50, Offset=448, OriginalSize=50 */
            buf[48] = 50; wr32(buf + 56, (DWORD)loff); wr32(buf + 64, 50);
            if (write_all_w(bad_wim, buf, (DWORD)(loff + 50))) {
                HANDLE hbad = pCreate(bad_wim, GENERIC_READ, OPEN_EXISTING, 0, 0, NULL);
                if (hbad) {
                    HANDLE hbi = pLoad(hbad, 1);
                    CHECK(hbi == NULL && GetLastError() == ERROR_BAD_FORMAT,
                          "WIMLoadImage rejects '..' path traversal entry (h=%p err=%lu)", hbi, (unsigned long)GetLastError());
                    if (hbi) pClose(hbi);
                    pClose(hbad);
                }
                DeleteFileW(bad_wim);
            }
        }
    }
    DeleteFileW(p1); DeleteFileW(p2); DeleteFileW(p3);
    RemoveDirectoryW(sub_dir); RemoveDirectoryW(src_dir);
    DeleteFileW(wim_f); DeleteFileW(wim2_f); DeleteFileW(swm_f); DeleteFileW(ext_f);
}

/* ==================================================================
 * 5. msdelta.dll real PA30 binary delta header & decoding
 * ================================================================== */
typedef INT64 T_DFT;
typedef INT64 T_DFL;
typedef struct { const void *lpcStart; SIZE_T uSize; BOOL Editable; } T_DIN;
typedef struct { void *lpStart; SIZE_T uSize; } T_DOUT;
typedef struct { DWORD HashSize; BYTE HashValue[32]; } T_DHASH;
typedef struct {
    T_DFT FileTypeSet, FileType;
    T_DFL Flags;
    SIZE_T TargetSize;
    FILETIME TargetFileTime;
    DWORD TargetHashAlgId;
    T_DHASH TargetHash;
} T_DHDR;

static void test_msdelta_pa30(void)
{
    HMODULE hD = LoadLibraryA("msdelta.dll");
    CHECK(hD != NULL, "LoadLibrary(msdelta.dll)");
    if (!hD) return;

    typedef BOOL (WINAPI *cb_t)(T_DFT, T_DFL, T_DFL, T_DIN, T_DIN, T_DIN, T_DIN, T_DIN, const FILETIME *, DWORD, T_DOUT *);
    typedef BOOL (WINAPI *ab_t)(T_DFL, T_DIN, T_DIN, T_DOUT *);
    typedef BOOL (WINAPI *gi_t)(T_DIN, T_DHDR *);
    typedef BOOL (WINAPI *df_t)(void *);
    cb_t pCreateB = (cb_t)(void *)GetProcAddress(hD, "CreateDeltaB");
    ab_t pApplyB = (ab_t)(void *)GetProcAddress(hD, "ApplyDeltaB");
    gi_t pInfoB = (gi_t)(void *)GetProcAddress(hD, "GetDeltaInfoB");
    df_t pFree = (df_t)(void *)GetProcAddress(hD, "DeltaFree");
    CHECK(pCreateB && pApplyB && pInfoB && pFree, "msdelta exports resolved");

    const char *src = "BASE_FILE_CONTENT_0123456789_COMMON_BLOCK_ABCDEFGHIJKLMNOPQRSTUVWXYZ_END";
    const char *tgt = "BASE_FILE_CONTENT_0123456789_PATCHED_BLOCK_ABCDEFGHIJKLMNOPQRSTUVWXYZ_NEW!";
    T_DIN sin = { src, strlen(src), FALSE }, tin = { tgt, strlen(tgt), FALSE }, ein = { NULL, 0, FALSE };
    T_DOUT dout = {0}, rout = {0};
    FILETIME ft = { 0xCAFE1234u, 0x01DB5678u };
    SetLastError(0x13572468u);
    CHECK(pCreateB(1, 0, 0, sin, tin, ein, ein, ein, &ft, 0x8004 /* SHA1 */, &dout) && dout.lpStart && dout.uSize > 128 && GetLastError() == 0,
          "CreateDeltaB real PA30 clears LastError (err=%lu)", (unsigned long)GetLastError());
    if (dout.lpStart) {
        const BYTE *b = (const BYTE *)dout.lpStart;
        /* Real MS-Delta PA30 puts 8-byte LE FILETIME directly at bytes 4..11 (NOT legacy version=1) */
        CHECK(memcmp(b, "PA30", 4) == 0 && rd32(b + 4) == 0xCAFE1234u && rd32(b + 8) == 0x01DB5678u,
              "CreateDeltaB emits real PA30 header with FILETIME at bytes 4..11 (got %08lx %08lx)",
              (unsigned long)rd32(b + 4), (unsigned long)rd32(b + 8));
        T_DIN din = { dout.lpStart, dout.uSize, FALSE };
        T_DHDR info; memset(&info, 0, sizeof info);
        CHECK(pInfoB(din, &info) && info.TargetSize == strlen(tgt) && info.TargetHashAlgId == 0x8004 &&
              info.TargetFileTime.dwLowDateTime == 0xCAFE1234u && info.TargetFileTime.dwHighDateTime == 0x01DB5678u,
              "GetDeltaInfoB real PA30");
        CHECK(pApplyB(0, sin, din, &rout) && rout.lpStart && rout.uSize == strlen(tgt) &&
              memcmp(rout.lpStart, tgt, rout.uSize) == 0, "ApplyDeltaB real PA30 LZXD round-trip");

        /* Test DCD\x01 + CRC32 wrapped real PA30 container */
        BYTE *wrapped = (BYTE *)malloc(dout.uSize + 8);
        if (wrapped) {
            memcpy(wrapped, "DCD\x01", 4);
            wr32(wrapped + 4, 0);
            memcpy(wrapped + 8, dout.lpStart, dout.uSize);
            T_DIN win = { wrapped, dout.uSize + 8, FALSE };
            T_DOUT wout = {0};
            T_DHDR winfo; memset(&winfo, 0, sizeof winfo);
            CHECK(pInfoB(win, &winfo) && winfo.TargetSize == strlen(tgt), "GetDeltaInfoB DCD-wrapped PA30");
            CHECK(pApplyB(0, sin, win, &wout) && wout.uSize == strlen(tgt) && memcmp(wout.lpStart, tgt, wout.uSize) == 0,
                  "ApplyDeltaB DCD-wrapped PA30");
            if (wout.lpStart) pFree(wout.lpStart);
            free(wrapped);
        }

        /* Win11 26100 (Wave F9 / #41c): synthetic legacy 128-byte PA30_HDR_ blobs are rejected with ERROR_INVALID_DATA */
        {
            static const BYTE md5_hi[16] = { 0x49,0xf6,0x8a,0x5c,0x84,0x93,0xec,0x2c,0x0b,0xf4,0x89,0x82,0x1c,0x21,0xfc,0x3b };
            BYTE leg[8 + 128 + 7];
            memset(leg, 0, sizeof leg);
            memcpy(leg, "DCD\x01", 4);
            BYTE *lh = leg + 8;
            memcpy(lh, "PA30", 4);
            wr32(lh + 4, 1); wr32(lh + 8, 1); wr32(lh + 16, 1); wr32(lh + 32, 2);
            wr32(lh + 48, 0x8003u); wr32(lh + 52, 16); memcpy(lh + 56, md5_hi, 16);
            wr32(lh + 96, 1);
            BYTE *lp = lh + 128;
            lp[0] = 0x01; wr32(lp + 1, 2); lp[5] = 'h'; lp[6] = 'i';
            T_DIN lin = { leg, sizeof leg, FALSE };
            T_DHDR linfo; memset(&linfo, 0, sizeof linfo);
            T_DOUT lout = {0};
            SetLastError(0);
            CHECK(!pInfoB(lin, &linfo) && GetLastError() == ERROR_INVALID_DATA, "Legacy 128B PA30 GetDeltaInfoB rejected");
            SetLastError(0);
            CHECK(!pApplyB(0, ein, lin, &lout) && GetLastError() == ERROR_INVALID_DATA, "Legacy 128B PA30 ApplyDeltaB rejected");
            if (lout.lpStart) pFree(lout.lpStart);
        }

        /* Corrupted delta hash must fail with ERROR_INVALID_DATA */
        BYTE *corrupt = (BYTE *)malloc(dout.uSize);
        if (corrupt) {
            memcpy(corrupt, dout.lpStart, dout.uSize);
            corrupt[dout.uSize - 1] ^= 0xFF;
            T_DIN cin = { corrupt, dout.uSize, FALSE };
            T_DOUT cout = {0};
            CHECK(!pApplyB(0, sin, cin, &cout) && GetLastError() == ERROR_INVALID_DATA, "Corrupted PA30 rejected");
            free(corrupt);
        }

        /* Real PA30 with CRC32 hash_alg_id=32 parsed via unaligned GetDeltaInfoB */
        {
            T_DOUT d32 = {0};
            if (pCreateB(1, 0, 0, sin, tin, ein, ein, ein, &ft, 32 /* ALG_ID CRC32 */, &d32) && d32.lpStart) {
                BYTE ubuf[sizeof(T_DHDR) + 8]; memset(ubuf, 0xAA, sizeof ubuf);
                T_DIN lin = { d32.lpStart, d32.uSize, FALSE };
                BOOL uok = pInfoB(lin, (T_DHDR *)(ubuf + 1));
                T_DHDR got; memcpy(&got, ubuf + 1, sizeof got);
                CHECK(uok && got.TargetSize == strlen(tgt) && got.TargetHashAlgId == 32 && got.TargetHash.HashSize == 4,
                      "Real PA30 CRC32 alg=32 unaligned GetDeltaInfoB");
                pFree(d32.lpStart);
            } else {
                CHECK(0, "CreateDeltaB CRC32 alg=32 failed");
            }
        }

        /* Multi-block (>64 KiB, 4 LZX blocks) PA30 round-trip exercises 64-bit LZX bit_buf */
        {
            const SIZE_T msz = 200u * 1024u;
            BYTE *msrc = (BYTE *)malloc(msz), *mtgt = (BYTE *)malloc(msz);
            if (msrc && mtgt) {
                for (SIZE_T i = 0; i < msz; i++) {
                    msrc[i] = (BYTE)((i * 37u + 11u) & 0xFFu);
                    mtgt[i] = (BYTE)((i * 37u + ((i & 0x3FFu) == 0 ? 99u : 11u)) & 0xFFu);
                }
                T_DIN msin = { msrc, msz, FALSE }, mtin = { mtgt, msz, FALSE };
                T_DOUT mdout = {0}, mrout = {0};
                BOOL cok = pCreateB(1, 0, 0, msin, mtin, ein, ein, ein, NULL, 0x8004, &mdout);
                BOOL aok = FALSE;
                if (cok && mdout.lpStart) {
                    T_DIN mdin = { mdout.lpStart, mdout.uSize, FALSE };
                    aok = pApplyB(0, msin, mdin, &mrout);
                }
                CHECK(cok && aok && mrout.lpStart && mrout.uSize == msz && memcmp(mrout.lpStart, mtgt, msz) == 0,
                      "Multi-block 200KiB PA30 CreateDeltaB+ApplyDeltaB round-trip (cok=%d aok=%d)", cok, aok);
                if (mrout.lpStart) pFree(mrout.lpStart);
                if (mdout.lpStart) pFree(mdout.lpStart);
            }
            free(msrc); free(mtgt);
        }

        if (rout.lpStart) pFree(rout.lpStart);
        pFree(dout.lpStart);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_schannel_ntlm();
    test_rpcproxy_oicf();
    test_psoa_psdispatch();
    test_wimgapi();
    test_msdelta_pa30();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_STUBS_P0_W5_1440 FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_STUBS_P0_W5_1440 OK (%d checks)\n", g_pass);
    return 0;
}
