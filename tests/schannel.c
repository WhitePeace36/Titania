/* SSPI Schannel client against tests/tls_echo.py (self-signed CN=localhost, echoes upper-cased).
 * usage: schannel.exe PORT */
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <schannel.h>
#include <security.h>
#include <sspi.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static int port;
static char rbuf[1 << 17];
static int rlen;   /* received, not yet used bytes in rbuf */

static SOCKET dial(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET; a.sin_port = htons((u_short)port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (struct sockaddr *)&a, sizeof a)) { printf("connect failed %d\n", WSAGetLastError()); return INVALID_SOCKET; }
    return s;
}
static int send_all(SOCKET s, const void *p, int n)
{
    for (int k = 0; k < n; ) { int r = send(s, (const char *)p + k, n - k, 0); if (r <= 0) return 0; k += r; }
    return 1;
}
static int recv_more(SOCKET s)
{
    int r = recv(s, rbuf + rlen, (int)sizeof rbuf - rlen, 0);
    if (r > 0) rlen += r;
    return r;
}

/* the usual client handshake loop */
static SECURITY_STATUS handshake(SOCKET s, CredHandle *cred, CtxtHandle *ctx, const char *host)
{
    DWORD req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM, attr;
    SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
    SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
    SECURITY_STATUS st = InitializeSecurityContextA(cred, NULL, (SEC_CHAR *)host, req, 0, 0, NULL, 0, ctx, &od, &attr, NULL);
    if (st != SEC_I_CONTINUE_NEEDED) return st;
    CHECK(ob.cbBuffer > 0 && (attr & ISC_RET_ALLOCATED_MEMORY), "ClientHello token %lu", ob.cbBuffer);
    send_all(s, ob.pvBuffer, (int)ob.cbBuffer);
    FreeContextBuffer(ob.pvBuffer);
    rlen = 0;
    int need_read = 1;
    for (;;) {
        if (need_read && recv_more(s) <= 0) return -1;
        SecBuffer ib[2] = { { (ULONG)rlen, SECBUFFER_TOKEN, rbuf }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
        ob.cbBuffer = 0; ob.pvBuffer = NULL; ob.BufferType = SECBUFFER_TOKEN;
        st = InitializeSecurityContextA(cred, ctx, (SEC_CHAR *)host, req, 0, 0, &id, 0, NULL, &od, &attr, NULL);
        if (st == SEC_E_INCOMPLETE_MESSAGE) { need_read = 1; continue; }
        if (ob.cbBuffer && ob.pvBuffer) { send_all(s, ob.pvBuffer, (int)ob.cbBuffer); FreeContextBuffer(ob.pvBuffer); }
        if (ib[1].BufferType == SECBUFFER_EXTRA) { memmove(rbuf, rbuf + rlen - ib[1].cbBuffer, ib[1].cbBuffer); rlen = (int)ib[1].cbBuffer; }
        else rlen = 0;
        if (st != SEC_I_CONTINUE_NEEDED) return st;
        need_read = rlen == 0;
    }
}

/* one message out, its upper-cased echo back (possibly over several records) */
static int roundtrip(SOCKET s, CtxtHandle *ctx, const char *msg, int len)
{
    SecPkgContext_StreamSizes sz;
    if (QueryContextAttributesA(ctx, SECPKG_ATTR_STREAM_SIZES, &sz) != SEC_E_OK) return 0;
    static char out[16384 + 512];
    int sent = 0;
    while (sent < len) {
        int n = len - sent > (int)sz.cbMaximumMessage ? (int)sz.cbMaximumMessage : len - sent;
        memcpy(out + sz.cbHeader, msg + sent, n);
        SecBuffer b[4] = { { sz.cbHeader, SECBUFFER_STREAM_HEADER, out }, { (ULONG)n, SECBUFFER_DATA, out + sz.cbHeader },
                           { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, out + sz.cbHeader + n }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
        SECURITY_STATUS st = EncryptMessage(ctx, 0, &d, 0);
        if (st != SEC_E_OK) { printf("EncryptMessage %#lx\n", st); return 0; }
        if (!send_all(s, out, (int)(b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer))) return 0;
        sent += n;
    }
    static char got[1 << 17];
    int have = 0, incomplete = 0;
    while (have < len) {
        if (!rlen && recv_more(s) <= 0) return 0;
        SecBuffer b[4] = { { (ULONG)rlen, SECBUFFER_DATA, rbuf }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
        SECURITY_STATUS st = DecryptMessage(ctx, &d, 0, NULL);
        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            int missing = 0;
            for (int i = 0; i < 4; i++) if (b[i].BufferType == SECBUFFER_MISSING) missing = 1;
            if (!missing) { printf("INCOMPLETE without a MISSING buffer\n"); return 0; }
            incomplete++;
            if (recv_more(s) <= 0) return 0;
            continue;
        }
        if (st != SEC_E_OK) { printf("DecryptMessage %#lx\n", st); return 0; }
        SecBuffer *data = NULL, *extra = NULL;
        for (int i = 0; i < 4; i++) { if (b[i].BufferType == SECBUFFER_DATA) data = &b[i]; if (b[i].BufferType == SECBUFFER_EXTRA) extra = &b[i]; }
        if (data) { memcpy(got + have, data->pvBuffer, data->cbBuffer); have += (int)data->cbBuffer; }
        if (extra) { memmove(rbuf, rbuf + rlen - extra->cbBuffer, extra->cbBuffer); rlen = (int)extra->cbBuffer; } else rlen = 0;
    }
    for (int i = 0; i < len; i++) {
        char e = msg[i] >= 'a' && msg[i] <= 'z' ? (char)(msg[i] - 32) : msg[i];
        if (got[i] != e) { printf("echo differs at %d\n", i); return 0; }
    }
    return have == len;
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: schannel PORT\n"); return 2; }
    port = atoi(argv[1]);
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);

    PSecurityFunctionTableA t = InitSecurityInterfaceA();
    CHECK(t && t->EncryptMessage && t->InitializeSecurityContextA, "InitSecurityInterface");
    PSecPkgInfoA pi = NULL;
    CHECK(QuerySecurityPackageInfoA((SEC_CHAR *)UNISP_NAME_A, &pi) == SEC_E_OK && pi && pi->cbMaxToken >= 16384, "package info");
    if (pi) FreeContextBuffer(pi);
    CHECK(QuerySecurityPackageInfoA((SEC_CHAR *)"Kerberos", &pi) == SEC_E_SECPKG_NOT_FOUND, "no Kerberos");

    /* manual validation: connect, check the server certificate ourselves */
    SCHANNEL_CRED sc = { 0 };
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    CredHandle cred; TimeStamp exp;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, &exp) == SEC_E_OK, "credentials");
    SecPkgCred_SupportedProtocols sp = { 0 };
    CHECK(QueryCredentialsAttributesA(&cred, SECPKG_ATTR_SUPPORTED_PROTOCOLS, &sp) == SEC_E_OK && sp.grbitProtocol == SP_PROT_TLS1_2_CLIENT, "protocols %#lx (SCHANNEL_CRED layout)", sp.grbitProtocol);
    SOCKET s = dial();
    CtxtHandle ctx;
    SECURITY_STATUS st = handshake(s, &cred, &ctx, "localhost");
    CHECK(st == SEC_E_OK, "handshake %#lx", st);
    if (st == SEC_E_OK) {
        SecPkgContext_ConnectionInfo ci;
        CHECK(QueryContextAttributesA(&ctx, SECPKG_ATTR_CONNECTION_INFO, &ci) == SEC_E_OK && ci.dwProtocol == SP_PROT_TLS1_2_CLIENT && ci.dwCipherStrength >= 128, "connection info %#lx", ci.dwProtocol);
        PCCERT_CONTEXT cert = NULL;
        CHECK(QueryContextAttributesA(&ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cert) == SEC_E_OK && cert, "remote cert");
        if (cert) {
            char name[128] = "";
            CertGetNameStringA(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, sizeof name);
            CHECK(!strcmp(name, "localhost"), "certificate name '%s'", name);
            CertFreeCertificateContext(cert);
        }
        const char *hello = "hello schannel";
        CHECK(roundtrip(s, &ctx, hello, (int)strlen(hello)), "short roundtrip");
        static char big[50000];
        for (int i = 0; i < (int)sizeof big; i++) big[i] = "abcdefghijklmnopqrstuvwxyz0123456789"[i % 36];
        CHECK(roundtrip(s, &ctx, big, (int)sizeof big), "50000-byte roundtrip (several records)");

        /* a partial record is reported, not consumed */
        SecBuffer b[4] = { { 3, SECBUFFER_DATA, rbuf }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
        memcpy(rbuf, "\x17\x03\x03", 3);
        CHECK(DecryptMessage(&ctx, &d, 0, NULL) == SEC_E_INCOMPLETE_MESSAGE && b[1].BufferType == SECBUFFER_MISSING && b[1].cbBuffer == 2, "incomplete header");

        /* M3 regression: cBuffers > 0 with pBuffers == NULL, and NULL pvBuffer in EncryptMessage / ISC */
        SecBufferDesc null_bufs = { SECBUFFER_VERSION, 2, NULL };
        CHECK(ApplyControlToken(&ctx, &null_bufs) == SEC_E_UNSUPPORTED_FUNCTION, "ApplyControlToken NULL pBuffers");
        CHECK(EncryptMessage(&ctx, 0, &null_bufs, 0) == SEC_E_INVALID_TOKEN, "EncryptMessage NULL pBuffers");
        CHECK(DecryptMessage(&ctx, &null_bufs, 0, NULL) == SEC_E_INVALID_TOKEN, "DecryptMessage NULL pBuffers");
        DWORD tmp_attr = 0;
        CHECK(InitializeSecurityContextA(&cred, &ctx, (SEC_CHAR *)"localhost", ISC_REQ_STREAM, 0, 0, &null_bufs, 0, NULL, &null_bufs, &tmp_attr, NULL) == SEC_E_OK, "ISC NULL pBuffers");

        char enc_hdr[64], enc_dat[16] = "hi", enc_trl[64];
        SecBuffer eb_null_hdr[3] = { { sizeof enc_hdr, SECBUFFER_STREAM_HEADER, NULL }, { 2, SECBUFFER_DATA, enc_dat }, { sizeof enc_trl, SECBUFFER_STREAM_TRAILER, enc_trl } };
        SecBufferDesc ed_null_hdr = { SECBUFFER_VERSION, 3, eb_null_hdr };
        CHECK(EncryptMessage(&ctx, 0, &ed_null_hdr, 0) == SEC_E_INVALID_TOKEN, "EncryptMessage NULL hdr pvBuffer");
        SecBuffer eb_null_trl[3] = { { sizeof enc_hdr, SECBUFFER_STREAM_HEADER, enc_hdr }, { 2, SECBUFFER_DATA, enc_dat }, { sizeof enc_trl, SECBUFFER_STREAM_TRAILER, NULL } };
        SecBufferDesc ed_null_trl = { SECBUFFER_VERSION, 3, eb_null_trl };
        CHECK(EncryptMessage(&ctx, 0, &ed_null_trl, 0) == SEC_E_INVALID_TOKEN, "EncryptMessage NULL trl pvBuffer");
        SecBuffer eb_null_dat[3] = { { sizeof enc_hdr, SECBUFFER_STREAM_HEADER, enc_hdr }, { 2, SECBUFFER_DATA, NULL }, { sizeof enc_trl, SECBUFFER_STREAM_TRAILER, enc_trl } };
        SecBufferDesc ed_null_dat = { SECBUFFER_VERSION, 3, eb_null_dat };
        CHECK(EncryptMessage(&ctx, 0, &ed_null_dat, 0) == SEC_E_INVALID_TOKEN, "EncryptMessage NULL data pvBuffer");

        /* M4 regression: unaligned caller-supplied void* buffers in QueryContextAttributes & ApplyControlToken */
        unsigned char unal_ss[sizeof(SecPkgContext_StreamSizes) + 8];
        CHECK(QueryContextAttributesA(&ctx, SECPKG_ATTR_STREAM_SIZES, unal_ss + 1) == SEC_E_OK, "unaligned STREAM_SIZES");
        SecPkgContext_StreamSizes ss_copy; memcpy(&ss_copy, unal_ss + 1, sizeof ss_copy);
        CHECK(ss_copy.cbMaximumMessage == 16384 && ss_copy.cBuffers == 4, "unaligned STREAM_SIZES values");

        unsigned char unal_ci[sizeof(SecPkgContext_ConnectionInfo) + 8];
        CHECK(QueryContextAttributesA(&ctx, SECPKG_ATTR_CONNECTION_INFO, unal_ci + 1) == SEC_E_OK, "unaligned CONNECTION_INFO");
        SecPkgContext_ConnectionInfo ci_copy; memcpy(&ci_copy, unal_ci + 1, sizeof ci_copy);
        CHECK(ci_copy.dwProtocol == SP_PROT_TLS1_2_CLIENT && ci_copy.dwCipherStrength >= 128, "unaligned CONNECTION_INFO values");

        unsigned char unal_cert[sizeof(PCCERT_CONTEXT) + 8];
        CHECK(QueryContextAttributesA(&ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, unal_cert + 1) == SEC_E_OK, "unaligned REMOTE_CERT_CONTEXT");
        PCCERT_CONTEXT cert_copy = NULL; memcpy(&cert_copy, unal_cert + 1, sizeof cert_copy);
        CHECK(cert_copy != NULL, "unaligned REMOTE_CERT_CONTEXT ptr");
        if (cert_copy) CertFreeCertificateContext(cert_copy);

        unsigned char unal_sz[sizeof(SecPkgContext_Sizes) + 8];
        CHECK(QueryContextAttributesA(&ctx, SECPKG_ATTR_SIZES, unal_sz + 1) == SEC_E_OK, "unaligned ATTR_SIZES");
        SecPkgContext_Sizes sz_copy; memcpy(&sz_copy, unal_sz + 1, sizeof sz_copy);
        CHECK(sz_copy.cbMaxSignature == 16384 && sz_copy.cbBlockSize == 1, "unaligned ATTR_SIZES values");

        /* shutdown: close_notify using an unaligned DWORD token buffer (M4) */
        unsigned char unal_tok[sizeof(DWORD) + 4];
        DWORD type = SCHANNEL_SHUTDOWN;
        memcpy(unal_tok + 1, &type, sizeof type);
        SecBuffer tb = { sizeof type, SECBUFFER_TOKEN, unal_tok + 1 };
        SecBufferDesc td = { SECBUFFER_VERSION, 1, &tb };
        CHECK(ApplyControlToken(&ctx, &td) == SEC_E_OK, "ApplyControlToken unaligned");
        /* M3 regression: non-alloc output buffer with pvBuffer == NULL must not crash */
        SecBuffer ob_null = { 4096, SECBUFFER_TOKEN, NULL };
        SecBufferDesc od_null = { SECBUFFER_VERSION, 1, &ob_null };
        DWORD attr;
        CHECK(InitializeSecurityContextA(&cred, &ctx, (SEC_CHAR *)"localhost", ISC_REQ_STREAM, 0, 0, NULL, 0, NULL, &od_null, &attr, NULL) == SEC_E_INVALID_TOKEN, "ISC non-alloc NULL pvBuffer");
        SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
        SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
        st = InitializeSecurityContextA(&cred, &ctx, (SEC_CHAR *)"localhost", ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM, 0, 0, NULL, 0, NULL, &od, &attr, NULL);
        CHECK(st == SEC_E_OK && ob.cbBuffer > 0, "close_notify token %#lx %lu", st, ob.cbBuffer);
        if (ob.pvBuffer) { send_all(s, ob.pvBuffer, (int)ob.cbBuffer); FreeContextBuffer(ob.pvBuffer); }
        DeleteSecurityContext(&ctx);
    }
    closesocket(s);
    FreeCredentialsHandle(&cred);

    /* M4 regression: unaligned SCHANNEL_CRED & QueryCredentialsAttributesA */
    unsigned char unal_sc[sizeof(SCHANNEL_CRED) + 8];
    memcpy(unal_sc + 1, &sc, sizeof sc);
    CredHandle ucred;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, unal_sc + 1, NULL, NULL, &ucred, &exp) == SEC_E_OK, "unaligned SCHANNEL_CRED");
    unsigned char unal_sp[sizeof(SecPkgCred_SupportedProtocols) + 8];
    CHECK(QueryCredentialsAttributesA(&ucred, SECPKG_ATTR_SUPPORTED_PROTOCOLS, unal_sp + 1) == SEC_E_OK, "unaligned QueryCredentialsAttributes");
    SecPkgCred_SupportedProtocols sp_copy; memcpy(&sp_copy, unal_sp + 1, sizeof sp_copy);
    CHECK(sp_copy.grbitProtocol == SP_PROT_TLS1_2_CLIENT, "unaligned protocols %#lx", sp_copy.grbitProtocol);
    CHECK(QueryCredentialsAttributesA(&ucred, SECPKG_ATTR_SUPPORTED_PROTOCOLS, NULL) == SEC_E_INVALID_PARAMETER, "NULL QueryCredentialsAttributes buf");
    FreeCredentialsHandle(&ucred);

    /* automatic validation rejects the self-signed certificate */
    SCHANNEL_CRED sa = { 0 };
    sa.dwVersion = SCHANNEL_CRED_VERSION;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sa, NULL, NULL, &cred, &exp) == SEC_E_OK, "credentials (auto)");
    s = dial();
    st = handshake(s, &cred, &ctx, "localhost");
    CHECK(st == SEC_E_UNTRUSTED_ROOT, "untrusted root expected, got %#lx", st);
    DeleteSecurityContext(&ctx);
    closesocket(s);
    FreeCredentialsHandle(&cred);

    if (!fails) printf("SCHANNEL OK\n");
    return fails != 0;
}
