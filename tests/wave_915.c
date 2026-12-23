/*
 * Wave 915: Win11 10.0.26100 rpcrt4 + secur32 + schannel conformance & Matrix OK->EXC zero-kill tests.
 */
#define SECURITY_WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#include <sspi.h>
#include <schannel.h>
#include <ntsecapi.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. Matrix OK->EXC zero-kill probes (rpcrt4) ---- */
static void test_rpcrt4_matrix_guards(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary(rpcrt4)");
    if (!hrpc) return;

    typedef void (WINAPI *fn_dbg_rel)(void *, void *);
    typedef LONG (WINAPI *fn_princ_a)(ULONG, char **);
    typedef LONG (WINAPI *fn_princ_w)(ULONG, WCHAR **);
    typedef LONG (WINAPI *fn_sm_dest)(void **);
    typedef void (WINAPI *fn_bs)(MIDL_STUB_MESSAGE *, unsigned char *, PFORMAT_STRING);
    typedef ULONG (WINAPI *fn_ms)(MIDL_STUB_MESSAGE *, PFORMAT_STRING);
    typedef LONG (WINAPI *fn_map_w32)(LONG);

    fn_dbg_rel pDbgRel = (fn_dbg_rel)(void *)GetProcAddress(hrpc, "CStdStubBuffer_DebugServerRelease");
    fn_princ_a pPrincA = (fn_princ_a)(void *)GetProcAddress(hrpc, "RpcServerInqDefaultPrincNameA");
    fn_princ_w pPrincW = (fn_princ_w)(void *)GetProcAddress(hrpc, "RpcServerInqDefaultPrincNameW");
    fn_sm_dest pSmDest = (fn_sm_dest)(void *)GetProcAddress(hrpc, "RpcSmDestroyClientContext");
    fn_map_w32 pMapW32 = (fn_map_w32)(void *)GetProcAddress(hrpc, "I_RpcMapWin32Status");

    CHECK(pDbgRel && pPrincA && pPrincW && pSmDest && pMapW32, "rpcrt4 exports present");

    /* CStdStubBuffer_DebugServerRelease with unmapped This must not fault */
    pDbgRel((void *)(ULONG_PTR)0x40, (void *)(ULONG_PTR)0x40);
    pDbgRel((void *)(ULONG_PTR)0xfff4, (void *)(ULONG_PTR)0x1000);

    /* RpcServerInqDefaultPrincNameA/W with Kerberos(16) and unmapped out ptr must return error, not AV */
    LONG stA = pPrincA(16, (char **)(ULONG_PTR)0x40);
    LONG stW = pPrincW(16, (WCHAR **)(ULONG_PTR)0x40);
    CHECK(stA != 0 && stW != 0, "RpcServerInqDefaultPrincName unmapped: A=%ld W=%ld", stA, stW);

    /* RpcSmDestroyClientContext catches bad pointers and returns STATUS_ACCESS_VIOLATION (0xc0000005) */
    CHECK((DWORD)pSmDest(NULL) == 0xC0000005u, "RpcSmDestroyClientContext(NULL)");
    CHECK((DWORD)pSmDest((void **)(ULONG_PTR)0x40) == 0xC0000005u, "RpcSmDestroyClientContext(0x40)");
    CHECK((DWORD)pSmDest((void **)(ULONG_PTR)0xfff4) == 0xC0000005u, "RpcSmDestroyClientContext(0xfff4)");
    void *null_ctx = NULL;
    CHECK(pSmDest(&null_ctx) == RPC_X_SS_CONTEXT_MISMATCH, "RpcSmDestroyClientContext(&NULL)");

    /* Win11 10.0.26100 truth: I_RpcMapWin32Status(1) == 1 */
    CHECK(pMapW32(1) == 1, "I_RpcMapWin32Status(1) == 1 (got 0x%lx)", (unsigned long)pMapW32(1));

    /* NDR BufferSize / MemorySize with zeroed / bad_cbsize stubs must not raise */
    unsigned char scratch[512];
    unsigned char bad_cb[512];
    memset(scratch, 0, sizeof(scratch));
    memset(bad_cb, 0, sizeof(bad_cb));
    *(DWORD *)bad_cb = 0xDEAD0001u;

    const char *bs_names[] = {
        "NdrPointerBufferSize", "NdrSimpleStructBufferSize",
        "NdrFixedArrayBufferSize", "NdrByteCountPointerBufferSize"
    };
    for (int i = 0; i < 4; i++) {
        fn_bs fn = (fn_bs)(void *)GetProcAddress(hrpc, bs_names[i]);
        CHECK(fn != NULL, "%s export", bs_names[i]);
        if (fn) {
            fn((MIDL_STUB_MESSAGE *)scratch, scratch, scratch);
            if (i == 0) fn((MIDL_STUB_MESSAGE *)bad_cb, bad_cb, bad_cb);
        }
    }

    const char *ms_names[] = {
        "NdrSimpleStructMemorySize", "NdrFixedArrayMemorySize",
        "NdrUserMarshalMemorySize", "NdrXmitOrRepAsMemorySize"
    };
    for (int i = 0; i < 4; i++) {
        fn_ms fn = (fn_ms)(void *)GetProcAddress(hrpc, ms_names[i]);
        CHECK(fn != NULL, "%s export", ms_names[i]);
        if (fn) {
            CHECK(fn((MIDL_STUB_MESSAGE *)scratch, scratch) == 0, "%s(scratch)", ms_names[i]);
            if (i >= 2) CHECK(fn((MIDL_STUB_MESSAGE *)bad_cb, bad_cb) == 0, "%s(bad_cb)", ms_names[i]);
        }
    }

    /* NdrServerContextMarshall with stale request BufferEnd after I_RpcGetBuffer */
    typedef void (WINAPI *fn_sc_m)(MIDL_STUB_MESSAGE *, NDR_SCONTEXT, NDR_RUNDOWN);
    fn_sc_m pScM = (fn_sc_m)(void *)GetProcAddress(hrpc, "NdrServerContextMarshall");
    if (pScM) {
        unsigned char req_buf[16] = {0};
        unsigned char rep_buf[32];
        memset(rep_buf, 0xAA, sizeof(rep_buf));
        RPC_MESSAGE rmsg;
        MIDL_STUB_MESSAGE sm;
        memset(&rmsg, 0, sizeof(rmsg));
        memset(&sm, 0, sizeof(sm));
        rmsg.Buffer = rep_buf;
        rmsg.BufferLength = sizeof(rep_buf);
        sm.RpcMsg = &rmsg;
        sm.BufferStart = req_buf;
        sm.BufferEnd = req_buf; /* stale request end (< rep_buf or != rep_buf) */
        sm.Buffer = rep_buf;
        pScM(&sm, NULL, NULL);
        CHECK(sm.Buffer == rep_buf + 20, "NdrServerContextMarshall advanced 20 bytes");
        unsigned char zeros[20] = {0};
        CHECK(memcmp(rep_buf, zeros, 20) == 0, "NdrServerContextMarshall wrote zeroed null context");
    }
}

/* ---- 2. LSA Negotiate pkg id 0 & LsaCallAuthenticationPackage out-param zeroing ---- */
static void test_lsa_negotiate(void)
{
    HANDLE lsa = NULL;
    NTSTATUS st = LsaConnectUntrusted(&lsa);
    CHECK(st == 0 && lsa != NULL, "LsaConnectUntrusted: 0x%lx", (unsigned long)st);
    if (st != 0 || !lsa) return;

    char neg_name[] = "Negotiate";
    LSA_STRING s = { (USHORT)strlen(neg_name), (USHORT)(strlen(neg_name) + 1), neg_name };
    ULONG id = 0xdeadbeef;
    st = LsaLookupAuthenticationPackage(lsa, &s, &id);
    CHECK(st == 0 && id == 0, "Negotiate pkg id == 0 (got st=0x%lx id=%lu)", (unsigned long)st, (unsigned long)id);

    ULONG size = 0xdeadbeef;
    NTSTATUS call_st = (NTSTATUS)0xdeadbeef;
    st = LsaCallAuthenticationPackage(lsa, 0, NULL, 0, NULL, &size, &call_st);
    CHECK(st == (NTSTATUS)0xC000000D && size == 0 && call_st == 0,
          "LsaCall(NULL) st=0x%lx size=%lu call_st=0x%lx", (unsigned long)st, (unsigned long)size, (unsigned long)call_st);

    void *resp = (void *)(ULONG_PTR)0xdeadbeef;
    size = 0xdeadbeef;
    call_st = (NTSTATUS)0xdeadbeef;
    st = LsaCallAuthenticationPackage(lsa, 0xdeadbeef, NULL, 0, &resp, &size, &call_st);
    CHECK(st == (NTSTATUS)0xC00000FE && resp == NULL && size == 0 && call_st == 0,
          "LsaCall(bad pkg) st=0x%lx resp=%p size=%lu", (unsigned long)st, resp, (unsigned long)size);

    ULONG req[3] = { 1 /* NegGetCallerName */, 0, 0 };
    resp = NULL; size = 0; call_st = (NTSTATUS)0xdeadbeef;
    st = LsaCallAuthenticationPackage(lsa, 0, req, sizeof(req), &resp, &size, &call_st);
    CHECK(st == 0 && call_st == 0 && resp != NULL && size >= sizeof(ULONG) + sizeof(void *),
          "NegGetCallerName st=0x%lx resp=%p size=%lu", (unsigned long)st, resp, (unsigned long)size);
    if (resp) LsaFreeReturnBuffer(resp);

    LsaDeregisterLogonProcess(lsa);
}

/* ---- 3. NTLM / Negotiate SSPI attributes, mutual auth, signing & sealing ---- */
static void test_ntlm_sspi(void)
{
    CredHandle ccred, scred;
    CtxtHandle cctx = {0}, sctx = {0};
    TimeStamp ttl;
    SEC_WINNT_AUTH_IDENTITY_A id;
    id.User = (unsigned char *)"testuser"; id.UserLength = 8;
    id.Domain = (unsigned char *)"WORKGROUP"; id.DomainLength = 9;
    id.Password = (unsigned char *)"testpass"; id.PasswordLength = 8;
    id.Flags = SEC_WINNT_AUTH_IDENTITY_ANSI;

    SECURITY_STATUS st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)"NTLM", SECPKG_CRED_OUTBOUND,
                                                   NULL, &id, NULL, NULL, &ccred, &ttl);
    CHECK(st == SEC_E_OK, "NTLM client cred: 0x%lx", (unsigned long)st);

    SecPkgCredentials_NamesA names = {0};
    st = QueryCredentialsAttributesA(&ccred, SECPKG_CRED_ATTR_NAMES, &names);
    CHECK(st == SEC_E_OK && names.sUserName && strcmp(names.sUserName, "WORKGROUP\\testuser") == 0,
          "NTLM cred name: %s", names.sUserName ? names.sUserName : "(null)");
    if (names.sUserName) FreeContextBuffer(names.sUserName);

    st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)"NTLM", SECPKG_CRED_INBOUND,
                                   NULL, NULL, NULL, NULL, &scred, &ttl);
    CHECK(st == SEC_E_OK, "NTLM server cred: 0x%lx", (unsigned long)st);

    /* Output buffer validation */
    ULONG attr = 0;
    CHECK(InitializeSecurityContextA(&ccred, NULL, NULL, ISC_REQ_CONFIDENTIALITY, 0,
                                     SECURITY_NETWORK_DREP, NULL, 0, &cctx, NULL, &attr, &ttl) == SEC_E_BUFFER_TOO_SMALL,
          "NTLM ISC NULL out -> SEC_E_BUFFER_TOO_SMALL");

    BYTE buf1[2888], buf2[2888], buf3[2888];
    SecBuffer b1 = { sizeof(buf1), SECBUFFER_TOKEN, buf1 };
    SecBuffer b2 = { sizeof(buf2), SECBUFFER_TOKEN, buf2 };
    SecBuffer b3 = { sizeof(buf3), SECBUFFER_TOKEN, buf3 };
    SecBufferDesc d1 = { SECBUFFER_VERSION, 1, &b1 };
    SecBufferDesc d2 = { SECBUFFER_VERSION, 1, &b2 };
    SecBufferDesc d3 = { SECBUFFER_VERSION, 1, &b3 };

    ULONG req = ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_MUTUAL_AUTH;
    st = InitializeSecurityContextA(&ccred, NULL, NULL, req, 0, SECURITY_NETWORK_DREP, NULL, 0, &cctx, &d1, &attr, &ttl);
    CHECK(st == SEC_I_CONTINUE_NEEDED && (attr & (ISC_RET_CONFIDENTIALITY | ISC_RET_INTEGRITY)) == (ISC_RET_CONFIDENTIALITY | ISC_RET_INTEGRITY),
          "NTLM ISC1 st=0x%lx attr=0x%lx", (unsigned long)st, (unsigned long)attr);

    st = AcceptSecurityContext(&scred, NULL, &d1, 0, SECURITY_NETWORK_DREP, &sctx, &d2, &attr, &ttl);
    CHECK(st == SEC_I_CONTINUE_NEEDED && (attr & (ASC_RET_CONFIDENTIALITY | ASC_RET_SEQUENCE_DETECT | ASC_RET_REPLAY_DETECT)) ==
          (ASC_RET_CONFIDENTIALITY | ASC_RET_SEQUENCE_DETECT | ASC_RET_REPLAY_DETECT),
          "NTLM ASC1 st=0x%lx attr=0x%lx", (unsigned long)st, (unsigned long)attr);

    st = InitializeSecurityContextA(NULL, &cctx, NULL, 0, 0, SECURITY_NETWORK_DREP, &d2, 0, &cctx, &d3, &attr, &ttl);
    CHECK(st == SEC_E_OK && (attr & ISC_RET_MUTUAL_AUTH) != 0,
          "NTLM ISC2 st=0x%lx attr=0x%lx", (unsigned long)st, (unsigned long)attr);

    st = AcceptSecurityContext(&scred, &sctx, &d3, 0, SECURITY_NETWORK_DREP, &sctx, NULL, &attr, &ttl);
    CHECK(st == SEC_E_OK && (attr & ASC_RET_INTEGRITY) != 0,
          "NTLM ASC2 st=0x%lx attr=0x%lx", (unsigned long)st, (unsigned long)attr);

    /* QueryContextAttributes: SIZES, KEY_INFO, SESSION_KEY, NEGOTIATION_INFO */
    SecPkgContext_Sizes sz = {0};
    CHECK(QueryContextAttributesA(&cctx, SECPKG_ATTR_SIZES, &sz) == SEC_E_OK &&
          sz.cbMaxSignature == 16 && sz.cbSecurityTrailer == 16 && sz.cbBlockSize == 1 /* with SEAL (this line on Win11 26100) */,
          "NTLM SIZES: sig=%lu trl=%lu blk=%lu", sz.cbMaxSignature, sz.cbSecurityTrailer, sz.cbBlockSize);

    SecPkgContext_KeyInfoA ki = {0};
    CHECK(QueryContextAttributesA(&cctx, SECPKG_ATTR_KEY_INFO, &ki) == SEC_E_OK &&
          ki.sSignatureAlgorithmName && strcmp(ki.sSignatureAlgorithmName, "HMAC-MD5") == 0 &&
          ki.sEncryptAlgorithmName && strcmp(ki.sEncryptAlgorithmName, "RSADSI RC4") == 0 &&
          ki.KeySize == 128 && ki.SignatureAlgorithm == 0xFFFFFF76u && ki.EncryptAlgorithm == CALG_RC4,
          "NTLM KEY_INFO");
    if (ki.sSignatureAlgorithmName) FreeContextBuffer(ki.sSignatureAlgorithmName);
    if (ki.sEncryptAlgorithmName) FreeContextBuffer(ki.sEncryptAlgorithmName);

    SecPkgContext_SessionKey sk = {0};
    CHECK(QueryContextAttributesA(&cctx, SECPKG_ATTR_SESSION_KEY, &sk) == SEC_E_OK &&
          sk.SessionKeyLength == 16 && sk.SessionKey != NULL, "NTLM SESSION_KEY");
    if (sk.SessionKey) FreeContextBuffer(sk.SessionKey);

    SecPkgContext_NegotiationInfoA ni = {0};
    CHECK(QueryContextAttributesA(&cctx, SECPKG_ATTR_NEGOTIATION_INFO, &ni) == SEC_E_OK &&
          ni.NegotiationState == SECPKG_NEGOTIATION_COMPLETE && ni.PackageInfo != NULL, "NTLM NEGOTIATION_INFO");
    if (ni.PackageInfo) {
        SIZE_T expected = sizeof(*ni.PackageInfo) + strlen(ni.PackageInfo->Name) + 1 + strlen(ni.PackageInfo->Comment) + 1;
        CHECK(HeapSize(GetProcessHeap(), 0, ni.PackageInfo) == expected, "NTLM PackageInfo HeapSize");
        FreeContextBuffer(ni.PackageInfo);
    }

    /* EncryptMessage / DecryptMessage with 16-byte trailer, reflection rejection, and preserved qop */
    BYTE trl[16] = {0};
    char msg[16] = "Hello, world!";
    SecBuffer eb[2] = { { 16, SECBUFFER_TOKEN, trl }, { 13, SECBUFFER_DATA, msg } };
    SecBufferDesc ed = { SECBUFFER_VERSION, 2, eb };
    CHECK(EncryptMessage(&cctx, 0, &ed, 0) == SEC_E_OK && *(DWORD *)trl == 1u, "NTLM EncryptMessage");
    ULONG qop = 0xdeadbeef;
    /* Reflected client-sealed message must be rejected by client DecryptMessage (direction binding) */
    CHECK(DecryptMessage(&cctx, &ed, 0, &qop) == SEC_E_MESSAGE_ALTERED && qop == 0xdeadbeef,
          "NTLM reflected DecryptMessage rejected");
    CHECK(DecryptMessage(&sctx, &ed, 0, &qop) == SEC_E_OK && qop == 0xdeadbeef && memcmp(msg, "Hello, world!", 13) == 0,
          "NTLM DecryptMessage");

    DeleteSecurityContext(&cctx);
    DeleteSecurityContext(&sctx);
    FreeCredentialsHandle(&ccred);
    FreeCredentialsHandle(&scred);
}

/* ---- 4. Schannel creds, alert/shutdown, DTLS retransmission ---- */
static void test_schannel_conformance(void)
{
    CredHandle cred;
    SCHANNEL_CRED sc;
    TimeStamp exp;

    /* Error precedence before out-handle check */
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, 0, NULL, NULL, NULL, NULL, NULL, NULL) == SEC_E_NO_CREDENTIALS,
          "Schannel use=0 -> NO_CREDENTIALS");
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, NULL, NULL) == SEC_E_NO_CREDENTIALS,
          "Schannel inbound NULL auth -> NO_CREDENTIALS");

    memset(&sc, 0, sizeof(sc));
    /* Win11 26100 (windows-26100-x86_64.tsv secur32:schannel:468,473): SCH_CRED_V3 -> SEC_E_UNKNOWN_CREDENTIALS */
    sc.dwVersion = SCH_CRED_V3;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, NULL) == SEC_E_UNKNOWN_CREDENTIALS,
          "Schannel V3 -> UNKNOWN_CREDENTIALS");
    sc.dwVersion = 1;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, NULL) == SEC_E_UNKNOWN_CREDENTIALS,
          "Schannel V1 -> UNKNOWN_CREDENTIALS");

    /* Protocol direction & DTLS+TLS mixing */
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, NULL) == SEC_E_ALGORITHM_MISMATCH,
          "Schannel outbound server-only proto -> ALGORITHM_MISMATCH");

    sc.grbitEnabledProtocols = SP_PROT_DTLS_CLIENT | SP_PROT_TLS1_CLIENT;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, NULL) == SEC_E_ALGORITHM_MISMATCH,
          "Schannel DTLS+TLS mix -> ALGORITHM_MISMATCH");

    /* Win11 24H2 (26100, secur32:schannel:257,640,700,1660,1928): TLS 1.0/1.1 disabled by default */
    sc.grbitEnabledProtocols = SP_PROT_TLS1_CLIENT;
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, NULL) == SEC_E_ALGORITHM_MISMATCH,
          "Schannel TLS 1.0 client cred disabled by default -> ALGORITHM_MISMATCH");

    /* Explicit TLS 1.2 client + QueryCredentialsAttributes + ApplyControlToken(SHUTDOWN/ALERT) */
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, NULL) == SEC_E_OK,
          "Schannel TLS 1.2 client cred");

    SecPkgCred_SupportedProtocols sp = {0};
    CHECK(QueryCredentialsAttributesA(&cred, SECPKG_ATTR_SUPPORTED_PROTOCOLS, &sp) == SEC_E_OK &&
          sp.grbitProtocol == SP_PROT_TLS1_2_CLIENT, "Schannel SUPPORTED_PROTOCOLS=0x%lx", sp.grbitProtocol);
    CHECK(QueryCredentialsAttributesA(&cred, SECPKG_ATTR_SUPPORTED_PROTOCOLS, NULL) == SEC_E_INTERNAL_ERROR,
          "Schannel SUPPORTED_PROTOCOLS NULL -> INTERNAL_ERROR");

    CtxtHandle ctx = {0};
    BYTE outbuf[2048];
    SecBuffer ob = { sizeof(outbuf), SECBUFFER_TOKEN, outbuf };
    SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
    ULONG attrs = 0;
    CHECK(InitializeSecurityContextA(&cred, NULL, (SEC_CHAR *)"localhost",
                                     ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM, 0, 0, NULL, 0, &ctx, &od, &attrs, NULL) == SEC_I_CONTINUE_NEEDED &&
          ob.cbBuffer > 0, "Schannel TLS 1.0 ClientHello");

    /* ApplyControlToken(SCHANNEL_SHUTDOWN) -> plaintext close_notify */
    DWORD shut = SCHANNEL_SHUTDOWN;
    SecBuffer ab = { sizeof(shut), SECBUFFER_TOKEN, &shut };
    SecBufferDesc ad = { SECBUFFER_VERSION, 1, &ab };
    CHECK(ApplyControlToken(&ctx, &ad) == SEC_E_OK, "ApplyControlToken(SHUTDOWN)");
    ob.cbBuffer = sizeof(outbuf);
    static const BYTE close_notify[7] = { 0x15, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00 };
    CHECK(InitializeSecurityContextA(&cred, &ctx, NULL, 0, 0, 0, NULL, 0, NULL, &od, &attrs, NULL) == SEC_E_OK &&
          ob.cbBuffer == 7 && memcmp(outbuf, close_notify, 7) == 0, "close_notify record");

    /* ApplyControlToken(SCHANNEL_ALERT) -> plaintext fatal bad_certificate */
    SCHANNEL_ALERT_TOKEN alert = { SCHANNEL_ALERT, TLS1_ALERT_FATAL, TLS1_ALERT_BAD_CERTIFICATE };
    ab.cbBuffer = sizeof(alert); ab.pvBuffer = &alert;
    CHECK(ApplyControlToken(&ctx, &ad) == SEC_E_OK, "ApplyControlToken(ALERT)");
    ob.cbBuffer = sizeof(outbuf);
    static const BYTE bad_cert[7] = { 0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x2a };
    CHECK(InitializeSecurityContextA(&cred, &ctx, NULL, 0, 0, 0, NULL, 0, NULL, &od, &attrs, NULL) == SEC_E_OK &&
          ob.cbBuffer == 7 && memcmp(outbuf, bad_cert, 7) == 0, "bad_certificate alert record");

    DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);

    /* DTLS ClientHello + retransmission sequence increment */
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = SP_PROT_DTLS_CLIENT | SP_PROT_DTLS1_2_CLIENT;
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, &exp) == SEC_E_OK,
          "DTLS cred");

    BYTE dtls1[2048], dtls2[2048], albuf[1024];
    SecBuffer db[2] = { { 1420, SECBUFFER_TOKEN, dtls1 }, { sizeof(albuf), SECBUFFER_ALERT, albuf } };
    SecBufferDesc dd = { SECBUFFER_VERSION, 2, db };
    ULONG dreq = ISC_REQ_MANUAL_CRED_VALIDATION | ISC_REQ_EXTENDED_ERROR | ISC_REQ_DATAGRAM |
                 ISC_REQ_USE_SUPPLIED_CREDS | ISC_REQ_CONFIDENTIALITY | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT;
    exp.LowPart = exp.HighPart = 0xdeadbeef;
    CHECK(InitializeSecurityContextA(&cred, NULL, (SEC_CHAR *)"winetest", dreq, 0, 16, NULL, 0, &ctx, &dd, &attrs, &exp) == SEC_I_CONTINUE_NEEDED &&
          db[0].cbBuffer > 11 && dtls1[10] == 0 && db[1].cbBuffer == 0 && exp.LowPart == 0 && exp.HighPart == 0,
          "DTLS initial ClientHello");
    ULONG len1 = db[0].cbBuffer;

    /* Zero SECBUFFER_ALERT -> SEC_E_INSUFFICIENT_MEMORY, newctx untouched */
    CtxtHandle ctx2 = { 0xdeadbeef, 0xdeadbeef };
    db[0].cbBuffer = 1420; db[0].pvBuffer = dtls2; db[1].cbBuffer = 0;
    CHECK(InitializeSecurityContextA(&cred, &ctx, (SEC_CHAR *)"winetest", dreq, 0, 16, NULL, 0, &ctx2, &dd, &attrs, &exp) == SEC_E_INSUFFICIENT_MEMORY &&
          ctx2.dwLower == 0xdeadbeef && ctx2.dwUpper == 0xdeadbeef, "DTLS zero alert -> INSUFFICIENT_MEMORY");

    /* Retransmit -> seq byte 10 == 1, same length & rest of packet matches */
    db[0].cbBuffer = 1420; db[1].cbBuffer = sizeof(albuf);
    CHECK(InitializeSecurityContextA(&cred, &ctx, (SEC_CHAR *)"winetest", dreq, 0, 16, NULL, 0, &ctx2, &dd, &attrs, &exp) == SEC_I_CONTINUE_NEEDED &&
          db[0].cbBuffer == len1 && dtls2[10] == 1 &&
          memcmp(dtls1, dtls2, 9) == 0 && memcmp(dtls1 + 11, dtls2 + 11, len1 - 11) == 0,
          "DTLS retransmission seq=1");

    DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);

    /* TLS server AcceptSecurityContext with fragmented initial ClientHello must not leak or write handle */
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &cred, &exp) == SEC_E_OK,
          "TLS server inbound cred");
    BYTE frag[3] = { 0x16, 0x03, 0x01 };
    SecBuffer sb_in[2] = { { sizeof(frag), SECBUFFER_TOKEN, frag }, { 0, SECBUFFER_EMPTY, NULL } };
    SecBufferDesc sd_in = { SECBUFFER_VERSION, 2, sb_in };
    SecBuffer sb_out = { sizeof(outbuf), SECBUFFER_TOKEN, outbuf };
    SecBufferDesc sd_out = { SECBUFFER_VERSION, 1, &sb_out };
    CtxtHandle sctx = { 0xdeadbeef, 0xdeadbeef };
    CHECK(AcceptSecurityContext(&cred, NULL, &sd_in, ASC_REQ_STREAM, SECURITY_NATIVE_DREP, &sctx, &sd_out, &attrs, NULL) == SEC_E_INCOMPLETE_MESSAGE &&
          sb_in[1].BufferType == SECBUFFER_MISSING && sb_in[1].cbBuffer == 2 &&
          sctx.dwLower == 0xdeadbeef && sctx.dwUpper == 0xdeadbeef,
          "TLS server fragmented initial ClientHello leaves newctx untouched");
    FreeCredentialsHandle(&cred);
}

int main(void)
{
    test_rpcrt4_matrix_guards();
    test_lsa_negotiate();
    test_ntlm_sspi();
    test_schannel_conformance();
    if (g_fail) {
        fprintf(stderr, "WAVE_915 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_915 OK\n");
    return 0;
}
