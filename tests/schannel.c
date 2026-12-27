/* SSPI Schannel client against tests/tls_echo.py (self-signed CN=localhost, echoes upper-cased).
 * usage: schannel.exe PORT [CHAINPORT] */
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
#include "raises.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static int port, chain_port;   /* chain_port: the listener whose certificate an intermediate CA issued */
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

/* "RESUMED?" through the connection: 1 if the server says the handshake resumed a session, 0 if not, -1 on error */
static int resumed(SOCKET s, CtxtHandle *ctx)
{
    SecPkgContext_StreamSizes sz;
    if (QueryContextAttributesA(ctx, SECPKG_ATTR_STREAM_SIZES, &sz) != SEC_E_OK) return -1;
    static char out[512];
    memcpy(out + sz.cbHeader, "RESUMED?", 8);
    SecBuffer b[4] = { { sz.cbHeader, SECBUFFER_STREAM_HEADER, out }, { 8, SECBUFFER_DATA, out + sz.cbHeader },
                       { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, out + sz.cbHeader + 8 }, { 0, SECBUFFER_EMPTY, NULL } };
    SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
    if (EncryptMessage(ctx, 0, &d, 0) != SEC_E_OK || !send_all(s, out, (int)(b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer))) return -1;
    for (;;) {
        if (!rlen && recv_more(s) <= 0) return -1;
        SecBuffer r[4] = { { (ULONG)rlen, SECBUFFER_DATA, rbuf }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc rd = { SECBUFFER_VERSION, 4, r };
        SECURITY_STATUS st = DecryptMessage(ctx, &rd, 0, NULL);
        if (st == SEC_E_INCOMPLETE_MESSAGE) { if (recv_more(s) <= 0) return -1; continue; }
        if (st != SEC_E_OK) return -1;
        SecBuffer *data = NULL, *extra = NULL;
        for (int i = 0; i < 4; i++) { if (r[i].BufferType == SECBUFFER_DATA) data = &r[i]; if (r[i].BufferType == SECBUFFER_EXTRA) extra = &r[i]; }
        int ans = -1;
        if (data && data->cbBuffer == 3 && !memcmp(data->pvBuffer, "YES", 3)) ans = 1;
        if (data && data->cbBuffer == 2 && !memcmp(data->pvBuffer, "NO", 2)) ans = 0;
        if (extra) { memmove(rbuf, rbuf + rlen - extra->cbBuffer, extra->cbBuffer); rlen = (int)extra->cbBuffer; } else rlen = 0;
        if (data && data->cbBuffer) return ans;
    }
}
/* the certificates SECPKG_ATTR_REMOTE_CERT_CONTEXT's store holds; *inter: one is CN=Titania Test Intermediate */
static int remote_chain(CtxtHandle *ctx, int *inter)
{
    PCCERT_CONTEXT cert = NULL;
    *inter = 0;
    if (QueryContextAttributesA(ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cert) != SEC_E_OK || !cert) return -1;
    int n = 0;
    for (PCCERT_CONTEXT c = NULL; (c = CertEnumCertificatesInStore(cert->hCertStore, c)); n++) {
        char name[128] = "";
        CertGetNameStringA(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, sizeof name);
        if (!strcmp(name, "Titania Test Intermediate")) *inter = 1;
    }
    CertFreeCertificateContext(cert);
    return n;
}

/* full duplex: one thread encrypts and sends while another decrypts the echoes on the same context, as every
 * HTTP/2 or WebSocket client does (bug: both ran on the one OpenSSL connection unlocked and corrupted it) */
enum { FD_MSGS = 300, FD_LEN = 500 };
static CtxtHandle *fd_ctx;
static SOCKET fd_sock;
static volatile LONG fd_wfail;
static DWORD WINAPI fd_writer(void *arg)
{
    (void)arg;
    SecPkgContext_StreamSizes sz;
    if (QueryContextAttributesA(fd_ctx, SECPKG_ATTR_STREAM_SIZES, &sz) != SEC_E_OK) { fd_wfail = 1; return 0; }
    static char out[FD_LEN + 512];
    for (int m = 0; m < FD_MSGS; m++) {
        for (int i = 0; i < FD_LEN; i++) out[sz.cbHeader + i] = (char)('a' + (m * FD_LEN + i) % 26);
        SecBuffer b[4] = { { sz.cbHeader, SECBUFFER_STREAM_HEADER, out }, { FD_LEN, SECBUFFER_DATA, out + sz.cbHeader },
                           { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, out + sz.cbHeader + FD_LEN }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
        if (EncryptMessage(fd_ctx, 0, &d, 0) != SEC_E_OK || !send_all(fd_sock, out, (int)(b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer))) { fd_wfail = 1; return 0; }
    }
    return 0;
}
static void full_duplex(CredHandle *cred)
{
    SOCKET s = dial();
    CtxtHandle ctx;
    if (handshake(s, cred, &ctx, "localhost") != SEC_E_OK) { CHECK(0, "full duplex handshake"); closesocket(s); return; }
    DWORD tmo = 10000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);   /* never hangs */
    fd_ctx = &ctx; fd_sock = s; fd_wfail = 0;
    HANDLE th = CreateThread(NULL, 0, fd_writer, NULL, 0, NULL);
    int have = 0, bad = -1;
    while (have < FD_MSGS * FD_LEN) {
        if (!rlen && recv_more(s) <= 0) break;
        SecBuffer b[4] = { { (ULONG)rlen, SECBUFFER_DATA, rbuf }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
        SECURITY_STATUS st = DecryptMessage(&ctx, &d, 0, NULL);
        if (st == SEC_E_INCOMPLETE_MESSAGE) { if (recv_more(s) <= 0) break; continue; }
        if (st != SEC_E_OK) { printf("full duplex DecryptMessage %#lx\n", st); break; }
        for (int i = 0; i < 4; i++)
            if (b[i].BufferType == SECBUFFER_DATA)
                for (ULONG k = 0; k < b[i].cbBuffer; k++, have++)
                    if (bad < 0 && ((char *)b[i].pvBuffer)[k] != (char)('A' + have % 26)) bad = have;
        int extra = 0;
        for (int i = 0; i < 4; i++) if (b[i].BufferType == SECBUFFER_EXTRA) extra = (int)b[i].cbBuffer;
        memmove(rbuf, rbuf + rlen - extra, extra); rlen = extra;
    }
    CHECK(th && WaitForSingleObject(th, 15000) == WAIT_OBJECT_0, "full duplex writer finished");
    CHECK(!fd_wfail, "full duplex EncryptMessage and send");
    CHECK(have == FD_MSGS * FD_LEN && bad < 0, "full duplex echo: %d of %d bytes, first wrong at %d", have, FD_MSGS * FD_LEN, bad);
    if (th) CloseHandle(th);
    DeleteSecurityContext(&ctx);
    closesocket(s);
    rlen = 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: schannel PORT\n"); return 2; }
    port = atoi(argv[1]);
    if (argc > 2) chain_port = atoi(argv[2]);
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);

    PSecurityFunctionTableA t = InitSecurityInterfaceA();
    CHECK(t && t->EncryptMessage && t->InitializeSecurityContextA, "InitSecurityInterface");
    PSecPkgInfoA pi = NULL;
    CHECK(QuerySecurityPackageInfoA((SEC_CHAR *)UNISP_NAME_A, &pi) == SEC_E_OK && pi && pi->cbMaxToken >= 16384, "package info");
    if (pi) FreeContextBuffer(pi);
    CHECK(QuerySecurityPackageInfoA((SEC_CHAR *)"Kerberos", &pi) == SEC_E_OK && pi && pi->cbMaxToken >= 16384, "Kerberos info");
    if (pi) { FreeContextBuffer(pi); pi = NULL; }
    CHECK(QuerySecurityPackageInfoA((SEC_CHAR *)"NoSuchPkg", &pi) == SEC_E_SECPKG_NOT_FOUND, "unknown package");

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
        /* Boundary record sizes through direct BIO_read EncryptMessage path (1 B .. 16384 B max record) */
        {
            static const int sizes[] = { 1, 17, 4096, 16384 };
            static char rmsg[16384];
            for (int k = 0; k < 4; k++) {
                int n = sizes[k];
                for (int i = 0; i < n; i++) rmsg[i] = (char)('a' + (i + k) % 26);
                CHECK(roundtrip(s, &ctx, rmsg, n), "record size %d roundtrip", n);
            }
        }
        static char big[50000];
        for (int i = 0; i < (int)sizeof big; i++) big[i] = "abcdefghijklmnopqrstuvwxyz0123456789"[i % 36];
        CHECK(roundtrip(s, &ctx, big, (int)sizeof big), "50000-byte roundtrip (several records)");

        /* a partial record is reported, not consumed */
        SecBuffer b[4] = { { 3, SECBUFFER_DATA, rbuf }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
        memcpy(rbuf, "\x17\x03\x03", 3);
        CHECK(DecryptMessage(&ctx, &d, 0, NULL) == SEC_E_INCOMPLETE_MESSAGE && b[1].BufferType == SECBUFFER_MISSING && b[1].cbBuffer == 10 /* of 13 (Win11 26100, own-tests schannel.c:272) */, "incomplete header");

        /* M3 regression: cBuffers > 0 with pBuffers == NULL, and NULL pvBuffer in EncryptMessage / ISC (raises and codes: this test on Windows 11 26100, q1440 own-tests) */
        SecBufferDesc null_bufs = { SECBUFFER_VERSION, 2, NULL };
        CHECK(ApplyControlToken(&ctx, &null_bufs) == SEC_E_INVALID_TOKEN, "ApplyControlToken NULL pBuffers");
        CHECK(RAISES_AV(EncryptMessage(&ctx, 0, &null_bufs, 0)), "EncryptMessage NULL pBuffers");
        CHECK(RAISES_AV(DecryptMessage(&ctx, &null_bufs, 0, NULL)), "DecryptMessage NULL pBuffers");
        DWORD tmp_attr = 0;
        CHECK(InitializeSecurityContextA(&cred, &ctx, (SEC_CHAR *)"localhost", ISC_REQ_STREAM, 0, 0, &null_bufs, 0, NULL, &null_bufs, &tmp_attr, NULL) == SEC_E_OK, "ISC NULL pBuffers");

        char enc_hdr[64], enc_dat[16] = "hi", enc_trl[64];
        SecBuffer eb_null_hdr[3] = { { sizeof enc_hdr, SECBUFFER_STREAM_HEADER, NULL }, { 2, SECBUFFER_DATA, enc_dat }, { sizeof enc_trl, SECBUFFER_STREAM_TRAILER, enc_trl } };
        SecBufferDesc ed_null_hdr = { SECBUFFER_VERSION, 3, eb_null_hdr };
        CHECK(EncryptMessage(&ctx, 0, &ed_null_hdr, 0) == (SECURITY_STATUS)0x80090329 /* SEC_E_ENCRYPT_FAILURE */, "EncryptMessage NULL hdr pvBuffer");
        SecBuffer eb_null_trl[3] = { { sizeof enc_hdr, SECBUFFER_STREAM_HEADER, enc_hdr }, { 2, SECBUFFER_DATA, enc_dat }, { sizeof enc_trl, SECBUFFER_STREAM_TRAILER, NULL } };
        SecBufferDesc ed_null_trl = { SECBUFFER_VERSION, 3, eb_null_trl };
        CHECK(EncryptMessage(&ctx, 0, &ed_null_trl, 0) == (SECURITY_STATUS)0x80090329, "EncryptMessage NULL trl pvBuffer");
        SecBuffer eb_null_dat[3] = { { sizeof enc_hdr, SECBUFFER_STREAM_HEADER, enc_hdr }, { 2, SECBUFFER_DATA, NULL }, { sizeof enc_trl, SECBUFFER_STREAM_TRAILER, enc_trl } };
        SecBufferDesc ed_null_dat = { SECBUFFER_VERSION, 3, eb_null_dat };
        CHECK(RAISES_AV(EncryptMessage(&ctx, 0, &ed_null_dat, 0)), "EncryptMessage NULL data pvBuffer");

        /* Audit High #8: 0-byte EncryptMessage succeeds cleanly with 0 header/trailer bytes */
        {
            SecPkgContext_StreamSizes zss;
            CHECK(QueryContextAttributesA(&ctx, SECPKG_ATTR_STREAM_SIZES, &zss) == SEC_E_OK, "0-byte stream sizes");
            unsigned char zhdr[64], ztrl[64];
            SecBuffer zb[3] = {
                { zss.cbHeader, SECBUFFER_STREAM_HEADER, zhdr },
                { 0, SECBUFFER_DATA, NULL },
                { zss.cbTrailer, SECBUFFER_STREAM_TRAILER, ztrl },
            };
            SecBufferDesc zd = { SECBUFFER_VERSION, 3, zb };
            CHECK(EncryptMessage(&ctx, 0, &zd, 0) == SEC_E_OK && zb[0].cbBuffer == 0 && zb[2].cbBuffer == 0,
                  "EncryptMessage 0-byte payload (%lu, %lu)", zb[0].cbBuffer, zb[2].cbBuffer);
            /* Connection remains intact after 0-byte EncryptMessage */
            CHECK(roundtrip(s, &ctx, "still-ok", 8), "roundtrip after 0-byte encrypt");
        }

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
    full_duplex(&cred);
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
    CHECK(QueryCredentialsAttributesA(&ucred, SECPKG_ATTR_SUPPORTED_PROTOCOLS, NULL) == SEC_E_INTERNAL_ERROR, "NULL QueryCredentialsAttributes buf");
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

    /* Audit High #8: invalid hostname/IP targets (with :port) must fail closed with SEC_E_INTERNAL_ERROR
     * instead of silently disabling hostname/IP verification. */
    {
        CtxtHandle bctx; DWORD attr = 0;
        SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL }; SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
        SECURITY_STATUS bs1 = InitializeSecurityContextA(&cred, NULL, (SEC_CHAR *)"example.com:443",
                                                         ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM, 0, 0, NULL, 0, &bctx, &od, &attr, NULL);
        CHECK(bs1 == SEC_E_INTERNAL_ERROR, "target with :port must fail closed, got %#lx", bs1);
        SECURITY_STATUS bs2 = InitializeSecurityContextA(&cred, NULL, (SEC_CHAR *)"[::1]:443",
                                                         ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM, 0, 0, NULL, 0, &bctx, &od, &attr, NULL);
        CHECK(bs2 == SEC_E_INTERNAL_ERROR, "bracketed IPv6 with :port must fail closed, got %#lx", bs2);
    }
    FreeCredentialsHandle(&cred);

    /* Audit High #8: SEC_E_BUFFER_TOO_SMALL retry without ISC_REQ_ALLOCATE_MEMORY must preserve
     * pending handshake output without double-feeding the peer's input token. */
    {
        SCHANNEL_CRED sm = { 0 };
        sm.dwVersion = SCHANNEL_CRED_VERSION;
        sm.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION;
        sm.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        CredHandle mcred; CtxtHandle mctx;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sm, NULL, NULL, &mcred, &exp) == SEC_E_OK, "buffer-too-small creds");
        SOCKET ms = dial();
        unsigned char obuf[16384], ibuf[16384];
        size_t in_len = 0;
        DWORD attr = 0, req = ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION;
        SecBuffer ob = { 4, SECBUFFER_TOKEN, obuf };   /* deliberately too small for ClientHello */
        SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
        SECURITY_STATUS mst = InitializeSecurityContextA(&mcred, NULL, (SEC_CHAR *)"localhost", req, 0, 0, NULL, 0, &mctx, &od, &attr, NULL);
        CHECK(mst == SEC_E_BUFFER_TOO_SMALL && ob.cbBuffer > 4, "ClientHello BUFFER_TOO_SMALL (%#lx, need %lu)", mst, ob.cbBuffer);
        if (mst == SEC_E_BUFFER_TOO_SMALL) {
            mst = InitializeSecurityContextA(&mcred, &mctx, (SEC_CHAR *)"localhost", req, 0, 0, NULL, 0, NULL, &od, &attr, NULL);
            CHECK(mst == SEC_I_CONTINUE_NEEDED && ob.cbBuffer > 0, "ClientHello retry (%#lx, %lu)", mst, ob.cbBuffer);
            if (ob.cbBuffer) send_all(ms, obuf, (int)ob.cbBuffer);
        }
        int tested_mid_retry = 0;
        while (mst == SEC_I_CONTINUE_NEEDED || mst == SEC_E_INCOMPLETE_MESSAGE) {
            int r = recv(ms, (char *)ibuf + in_len, (int)(sizeof ibuf - in_len), 0);
            if (r <= 0) break;
            in_len += (size_t)r;
            SecBuffer ib[2] = { { (ULONG)in_len, SECBUFFER_TOKEN, ibuf }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
            ob.pvBuffer = obuf;
            ob.cbBuffer = !tested_mid_retry ? 4 : sizeof obuf;   /* force mid-handshake SEC_E_BUFFER_TOO_SMALL */
            mst = InitializeSecurityContextA(&mcred, &mctx, (SEC_CHAR *)"localhost", req, 0, 0, &id, 0, NULL, &od, &attr, NULL);
            if (mst == SEC_E_BUFFER_TOO_SMALL) {
                tested_mid_retry = 1;
                CHECK(ob.cbBuffer > 4 && ob.cbBuffer <= sizeof obuf, "mid-handshake BUFFER_TOO_SMALL need %lu", ob.cbBuffer);
                /* Retry with the SAME input buffer and required output size: must NOT double-feed! */
                mst = InitializeSecurityContextA(&mcred, &mctx, (SEC_CHAR *)"localhost", req, 0, 0, &id, 0, NULL, &od, &attr, NULL);
            }
            if (mst == SEC_E_INCOMPLETE_MESSAGE) continue;
            if (ob.cbBuffer && (mst == SEC_I_CONTINUE_NEEDED || mst == SEC_E_OK)) send_all(ms, obuf, (int)ob.cbBuffer);
            if (ib[1].BufferType == SECBUFFER_EXTRA) { memmove(ibuf, ibuf + in_len - ib[1].cbBuffer, ib[1].cbBuffer); in_len = ib[1].cbBuffer; }
            else in_len = 0;
        }
        CHECK(tested_mid_retry && mst == SEC_E_OK, "mid-handshake BUFFER_TOO_SMALL retry completed (%d, %#lx)", tested_mid_retry, mst);
        if (mst == SEC_E_OK) {
            rlen = 0;
            CHECK(roundtrip(ms, &mctx, "retry-ok", 8), "retry roundtrip");
        }
        DeleteSecurityContext(&mctx);
        closesocket(ms);
        FreeCredentialsHandle(&mcred);
    }

    /* Part 4 Perf #2: shared SSL_CTX cache across repeated AcquireCredentialsHandle + session reuse & isolation */
    {
        SCHANNEL_CRED sc_man = { 0 };
        sc_man.dwVersion = SCHANNEL_CRED_VERSION;
        sc_man.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
        sc_man.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        for (int i = 0; i < 64; i++) {
            CredHandle ch; TimeStamp ce;
            CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc_man, NULL, NULL, &ch, &ce) == SEC_E_OK, "cached acquire %d", i);
            FreeCredentialsHandle(&ch);
        }
        /* Two distinct CredHandles to "localhost" must NOT share/resume each other's TLS session (Win11 contract) */
        CredHandle c1, c2; TimeStamp ce;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc_man, NULL, NULL, &c1, &ce) == SEC_E_OK, "reuse cred1");
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc_man, NULL, NULL, &c2, &ce) == SEC_E_OK, "reuse cred2");
        SOCKET s1 = dial(); CtxtHandle x1; rlen = 0;
        CHECK(handshake(s1, &c1, &x1, "localhost") == SEC_E_OK, "reuse handshake 1");
        CHECK(roundtrip(s1, &x1, "sess1", 5), "reuse roundtrip 1");
        DeleteSecurityContext(&x1); closesocket(s1);
        SOCKET s2 = dial(); CtxtHandle x2; rlen = 0;
        CHECK(handshake(s2, &c2, &x2, "localhost") == SEC_E_OK, "reuse handshake 2");
        CHECK(resumed(s2, &x2) == 0, "distinct CredHandle must not resume");
        CHECK(roundtrip(s2, &x2, "sess2", 5), "reuse roundtrip 2");
        DeleteSecurityContext(&x2); closesocket(s2);
        FreeCredentialsHandle(&c1); FreeCredentialsHandle(&c2);

        /* SCH_CRED_DISABLE_RECONNECTS must also handshake cleanly */
        SCHANNEL_CRED sc_norec = sc_man;
        sc_norec.dwFlags |= 0x00000080 /* SCH_CRED_DISABLE_RECONNECTS */;
        CredHandle cn;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc_norec, NULL, NULL, &cn, &ce) == SEC_E_OK, "norec cred");
        SOCKET s3 = dial(); CtxtHandle x3; rlen = 0;
        CHECK(handshake(s3, &cn, &x3, "localhost") == SEC_E_OK, "norec handshake");
        CHECK(roundtrip(s3, &x3, "norec", 5), "norec roundtrip");
        DeleteSecurityContext(&x3); closesocket(s3); FreeCredentialsHandle(&cn);

        /* Security isolation: verified credential to "localhost" MUST NOT reuse the manual/unverified session */
        SCHANNEL_CRED sc_ver = { 0 };
        sc_ver.dwVersion = SCHANNEL_CRED_VERSION;
        sc_ver.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        CredHandle cv;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc_ver, NULL, NULL, &cv, &ce) == SEC_E_OK, "verified cred");
        SOCKET s4 = dial(); CtxtHandle x4; rlen = 0;
        SECURITY_STATUS vst = handshake(s4, &cv, &x4, "localhost");
        CHECK(vst == SEC_E_UNTRUSTED_ROOT, "verified must reject despite cached manual session (%#lx)", vst);
        DeleteSecurityContext(&x4); closesocket(s4); FreeCredentialsHandle(&cv);
    }

    /* manual validation: a session is resumed only after the program used its connection (EncryptMessage /
     * DecryptMessage), which means it accepted the server's certificate. One it dropped unused (a rejected
     * certificate) is never resumed: the next connection checks a certificate again. */
    {
        SCHANNEL_CRED sm = { 0 };
        sm.dwVersion = SCHANNEL_CRED_VERSION;
        sm.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
        sm.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        CredHandle mc; TimeStamp me;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sm, NULL, NULL, &mc, &me) == SEC_E_OK, "manual cred (rejection)");
        SOCKET sa = dial(); CtxtHandle xa; rlen = 0;
        CHECK(handshake(sa, &mc, &xa, "reject.localhost") == SEC_E_OK, "rejected handshake");
        DeleteSecurityContext(&xa); closesocket(sa);   /* the program did not like the certificate */
        SOCKET sb = dial(); CtxtHandle xb; rlen = 0;
        CHECK(handshake(sb, &mc, &xb, "reject.localhost") == SEC_E_OK, "handshake after rejection");
        int rb = resumed(sb, &xb);
        CHECK(rb == 0, "a rejected (never used) session must not be resumed (%d)", rb);
        DeleteSecurityContext(&xb); closesocket(sb);
        SOCKET sc2 = dial(); CtxtHandle xc; rlen = 0;
        CHECK(handshake(sc2, &mc, &xc, "reject.localhost") == SEC_E_OK, "handshake after an accepted session");
        int rc = resumed(sc2, &xc);
        CHECK(rc == 1, "an accepted (used) session is resumed (%d)", rc);
        DeleteSecurityContext(&xc); closesocket(sc2);
        FreeCredentialsHandle(&mc);
    }

    /* a resumed handshake has no Certificate message: REMOTE_CERT_CONTEXT still carries the server's
     * intermediate (the chain of the session's full handshake), as CertGetCertificateChain needs it */
    if (chain_port) {
        int main_port = port;
        port = chain_port;
        SCHANNEL_CRED sm = { 0 };
        sm.dwVersion = SCHANNEL_CRED_VERSION;
        sm.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
        sm.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        CredHandle mc; TimeStamp me;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sm, NULL, NULL, &mc, &me) == SEC_E_OK, "manual cred (chain)");
        for (int round = 0; round < 3; round++) {
            SOCKET sx = dial(); CtxtHandle xx; rlen = 0; int inter = 0;
            CHECK(handshake(sx, &mc, &xx, "chain.localhost") == SEC_E_OK, "chain handshake %d", round);
            int n = remote_chain(&xx, &inter);
            CHECK(n == 2 && inter, "round %d: leaf and intermediate in the remote certificate's store (%d, %d)", round, n, inter);
            int r = resumed(sx, &xx);
            CHECK(r == (round ? 1 : 0), "round %d resumed %d", round, r);
            n = remote_chain(&xx, &inter);
            CHECK(n == 2 && inter, "round %d after use: chain (%d, %d)", round, n, inter);
            DeleteSecurityContext(&xx); closesocket(sx);
        }
        FreeCredentialsHandle(&mc);
        port = main_port;
    } else printf("skip: no chain server port\n");

    /* Topic 385: Unified TLS trust-store (custom Root CA + Disallowed override + live generation
     * refresh on the same CredHandle + session-cache invalidation when trust changes). */
    {
        /* 1. Fetch the server's self-signed localhost certificate via manual validation. */
        SCHANNEL_CRED sm = { 0 };
        sm.dwVersion = SCHANNEL_CRED_VERSION;
        sm.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
        sm.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        CredHandle mc; TimeStamp me;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sm, NULL, NULL, &mc, &me) == SEC_E_OK, "trust-store manual cred");
        SOCKET s0 = dial(); CtxtHandle x0; rlen = 0;
        CHECK(handshake(s0, &mc, &x0, "localhost") == SEC_E_OK, "trust-store manual handshake");
        PCCERT_CONTEXT srv = NULL;
        CHECK(QueryContextAttributesA(&x0, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &srv) == SEC_E_OK && srv != NULL, "trust-store remote cert");
        DeleteSecurityContext(&x0); closesocket(s0); FreeCredentialsHandle(&mc);

        if (srv) {
            /* 2. Acquire ONE automatic-validation credential and keep reusing it across store mutations. */
            SCHANNEL_CRED sv = { 0 };
            sv.dwVersion = SCHANNEL_CRED_VERSION;
            sv.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
            CredHandle vc; TimeStamp ve;
            CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sv, NULL, NULL, &vc, &ve) == SEC_E_OK, "trust-store auto cred");

            /* Before adding to Root: rejected as untrusted. */
            SOCKET st1 = dial(); CtxtHandle xt1; rlen = 0;
            SECURITY_STATUS r1 = handshake(st1, &vc, &xt1, "localhost");
            CHECK(r1 == SEC_E_UNTRUSTED_ROOT, "before Root add: expected UNTRUSTED_ROOT, got %#lx", r1);
            DeleteSecurityContext(&xt1); closesocket(st1);

            /* 3. Add server cert to HKCU Root store -> same CredHandle MUST immediately trust it. */
            HCERTSTORE hRoot = CertOpenSystemStoreW(0, L"Root");
            HCERTSTORE hDis  = CertOpenSystemStoreW(0, L"Disallowed");
            CHECK(hRoot != NULL && hDis != NULL, "open Root/Disallowed stores");
            PCCERT_CONTEXT added_root = NULL, added_dis = NULL;
            if (hRoot && hDis) {
                CHECK(CertAddCertificateContextToStore(hRoot, srv, CERT_STORE_ADD_REPLACE_EXISTING, &added_root) && added_root, "add to Root");

                SOCKET st2 = dial(); CtxtHandle xt2; rlen = 0;
                SECURITY_STATUS r2 = handshake(st2, &vc, &xt2, "localhost");
                CHECK(r2 == SEC_E_OK, "after Root add: expected SEC_E_OK, got %#lx", r2);
                if (r2 == SEC_E_OK) CHECK(roundtrip(st2, &xt2, "root-ok", 7), "after Root add roundtrip");
                DeleteSecurityContext(&xt2); closesocket(st2);

                /* Second handshake (exercises cached session under current trust generation). */
                SOCKET st2b = dial(); CtxtHandle xt2b; rlen = 0;
                SECURITY_STATUS r2b = handshake(st2b, &vc, &xt2b, "localhost");
                CHECK(r2b == SEC_E_OK, "after Root add (2nd): expected SEC_E_OK, got %#lx", r2b);
                DeleteSecurityContext(&xt2b); closesocket(st2b);

                /* 4. Add cert to Disallowed -> MUST immediately reject even though still in Root and session was cached! */
                CHECK(CertAddCertificateContextToStore(hDis, srv, CERT_STORE_ADD_REPLACE_EXISTING, &added_dis) && added_dis, "add to Disallowed");
                SOCKET st3 = dial(); CtxtHandle xt3; rlen = 0;
                SECURITY_STATUS r3 = handshake(st3, &vc, &xt3, "localhost");
                CHECK(r3 == SEC_E_UNTRUSTED_ROOT, "after Disallowed add: expected UNTRUSTED_ROOT, got %#lx", r3);
                DeleteSecurityContext(&xt3); closesocket(st3);

                /* 5. Remove cert from Disallowed -> MUST immediately succeed again. */
                CHECK(CertDeleteCertificateFromStore(added_dis), "delete from Disallowed");
                added_dis = NULL;
                SOCKET st4 = dial(); CtxtHandle xt4; rlen = 0;
                SECURITY_STATUS r4 = handshake(st4, &vc, &xt4, "localhost");
                CHECK(r4 == SEC_E_OK, "after Disallowed delete: expected SEC_E_OK, got %#lx", r4);
                DeleteSecurityContext(&xt4); closesocket(st4);

                /* 6. Remove cert from Root -> MUST immediately fail as untrusted again. */
                CHECK(CertDeleteCertificateFromStore(added_root), "delete from Root");
                added_root = NULL;
                SOCKET st5 = dial(); CtxtHandle xt5; rlen = 0;
                SECURITY_STATUS r5 = handshake(st5, &vc, &xt5, "localhost");
                CHECK(r5 == SEC_E_UNTRUSTED_ROOT, "after Root delete: expected UNTRUSTED_ROOT, got %#lx", r5);
                DeleteSecurityContext(&xt5); closesocket(st5);
            }
            if (added_dis) CertDeleteCertificateFromStore(added_dis);
            if (added_root) CertDeleteCertificateFromStore(added_root);
            if (hDis) CertCloseStore(hDis, 0);
            if (hRoot) CertCloseStore(hRoot, 0);
            FreeCredentialsHandle(&vc);
            CertFreeCertificateContext(srv);
        }
    }

    if (!fails) printf("SCHANNEL OK\n");
    return fails != 0;
}
