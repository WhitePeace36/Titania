/*
 * End-to-end contract & regression tests for Push-188 Non-Graphical Handoffs Domain 5
 * (Auth / TLS / Network / CredUI — NH-45..NH-51):
 *   NH-45: SEC_WINNT_AUTH_IDENTITY_EX2 (0x201) -> AcquireCredentialsHandle (NTLM/Negotiate + NT hash)
 *   NH-46: SCHANNEL_CRED::hRootStore & SCH_CREDENTIALS::hRootStore (v4/v5 client trust + server CA list)
 *   NH-47: ExportSecurityContext/ImportSecurityContext (NTLM pToken + RESET_NEW RC4 resync + DTLS/server/ALPN)
 *   NH-48: 3-tier CA -> Intermediate -> Leaf cert chains across Schannel, WinHTTP, HTTP.sys, WWSAPI, WLDAP32
 *   NH-49: WLDAP32 LDAP_OPT_CLIENT_CERTIFICATE, LDAP_OPT_SIGN/ENCRYPT/SSPI_FLAGS + SASL wrap, EX1/EX2, W19-24c
 *   NH-50: HTTP.sys cross-process SSLCertInfo registry persistence, NEGOTIATE_CLIENT_CERT + HttpReceiveClientCertificate,
 *          HttpCreateRequestQueue SD + OPEN_EXISTING access check + GetSecurityInfo + DuplicateHandle
 *   NH-51: CredPackAuthenticationBuffer / CredUnPackAuthenticationBuffer CRED_PACK_WOW_BUFFER + 64<->32 IPC
 */
#define SECURITY_WIN32
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <winhttp.h>
#include <http.h>
#include <sddl.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifndef SP_PROT_DTLS1_2_SERVER
#define SP_PROT_DTLS1_2_SERVER 0x00040000
#endif
#ifndef SP_PROT_DTLS1_2_CLIENT
#define SP_PROT_DTLS1_2_CLIENT 0x00080000
#endif
#ifndef SCH_CRED_DISABLE_RECONNECTS
#define SCH_CRED_DISABLE_RECONNECTS 0x00000080
#endif
#ifndef SECPKG_ATTR_ISSUER_LIST_EX
#define SECPKG_ATTR_ISSUER_LIST_EX 0x59
#endif
#ifndef SECPKG_ATTR_REMOTE_CERT_CONTEXT
#define SECPKG_ATTR_REMOTE_CERT_CONTEXT 0x53
#endif
#ifndef SECPKG_CONTEXT_EXPORT_RESET_NEW
#define SECPKG_CONTEXT_EXPORT_RESET_NEW 0x1
#endif
#ifndef SECPKG_CONTEXT_EXPORT_DELETE_OLD
#define SECPKG_CONTEXT_EXPORT_DELETE_OLD 0x2
#endif
#ifndef SECBUFFER_APPLICATION_PROTOCOLS
#define SECBUFFER_APPLICATION_PROTOCOLS 18
#endif
#ifndef SECBUFFER_DTLS_MTU
#define SECBUFFER_DTLS_MTU 22
#endif
#ifndef CRED_PACK_WOW_BUFFER
#define CRED_PACK_WOW_BUFFER 0x2
#endif
#ifndef HTTP_SERVICE_CONFIG_SSL_FLAG_NEGOTIATE_CLIENT_CERT
#define HTTP_SERVICE_CONFIG_SSL_FLAG_NEGOTIATE_CLIENT_CERT 0x00000002
#endif
#ifndef HTTP_CREATE_REQUEST_QUEUE_FLAG_OPEN_EXISTING
#define HTTP_CREATE_REQUEST_QUEUE_FLAG_OPEN_EXISTING 0x00000001
#endif

typedef struct {
    DWORD cAlpnIds;
    const void *rgstrAlpnIds;
    DWORD grbitDisabledProtocols;
    DWORD cDisabledCrypto;
    const void *pDisabledCrypto;
    DWORD dwFlags;
} T_TLS_PARAMS;

typedef struct {
    DWORD dwVersion;
    DWORD dwCredFormat;
    DWORD cCreds;
    const void *paCred;
    const void *hRootStore;
    DWORD cMappers;
    const void *aphMappers;
    DWORD dwSessionLifespan;
    DWORD dwFlags;
    DWORD cTlsParameters;
    const T_TLS_PARAMS *pTlsParameters;
} T_SCH_CREDS_V5;

typedef struct {
    ULONG  Version;
    USHORT cbHeaderLength;
    ULONG  cbStructureLength;
    ULONG  UserOffset;
    USHORT UserLength;
    ULONG  DomainOffset;
    USHORT DomainLength;
    ULONG  PackedCredentialsOffset;
    USHORT PackedCredentialsLength;
    ULONG  Flags;
    ULONG  PackageListOffset;
    USHORT PackageListLength;
} T_AUTH_ID_EX2;

typedef struct {
    ULONG Version;
    ULONG Length;
    WCHAR *User;
    ULONG UserLength;
    WCHAR *Domain;
    ULONG DomainLength;
    WCHAR *Password;
    ULONG PasswordLength;
    ULONG Flags;
    WCHAR *PackageList;
    ULONG PackageListLength;
} T_AUTH_ID_EX1;

typedef struct {
    ULONG CertFlags;
    ULONG CertEncodedSize;
    BYTE *pCertEncoded;
    HANDLE Token;
    BOOLEAN CertDeniedByMapper;
} T_HTTP_SSL_CLIENT_CERT_INFO;

/* ---------------- Helper: spawn self or peer-arch test binary ---------------- */
static BOOL build_peer_exe_path(BOOL peer_arch, char *out, size_t cap)
{
    char self[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, self, MAX_PATH);
    if (!n || n >= MAX_PATH) return FALSE;
    if (!peer_arch) {
        if (n + 1 > cap) return FALSE;
        memcpy(out, self, n + 1);
        return TRUE;
    }
    const char *mine = sizeof(void *) == 8 ? "\\build\\tests\\" : "\\build32\\tests\\";
    const char *theirs = sizeof(void *) == 8 ? "\\build32\\tests\\" : "\\build\\tests\\";
    char *hit = strstr(self, mine);
    if (!hit) {
        mine = sizeof(void *) == 8 ? "/build/tests/" : "/build32/tests/";
        theirs = sizeof(void *) == 8 ? "/build32/tests/" : "/build/tests/";
        hit = strstr(self, mine);
    }
    if (!hit) return FALSE;
    size_t pre = (size_t)(hit - self);
    int wr = snprintf(out, cap, "%.*s%s%s", (int)pre, self, theirs, hit + strlen(mine));
    if (wr <= 0 || (size_t)wr >= cap) return FALSE;
    return GetFileAttributesA(out) != INVALID_FILE_ATTRIBUTES;
}

/* ---------------- Helper: 3-tier CA -> Intermediate -> Leaf cert builder ---------------- */
typedef struct {
    HCRYPTPROV prov;
    CRYPT_KEY_PROV_INFO kpi;
    WCHAR container[64];
} KeyPair;

static BOOL make_key(KeyPair *kp, const WCHAR *name)
{
    memset(kp, 0, sizeof *kp);
    wcsncpy(kp->container, name, 63);
    HCRYPTKEY k = 0;
    CryptAcquireContextW(&kp->prov, kp->container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&kp->prov, kp->container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET))
        return FALSE;
    if (!CryptGenKey(kp->prov, AT_KEYEXCHANGE, 2048u << 16, &k)) {
        CryptReleaseContext(kp->prov, 0);
        kp->prov = 0;
        return FALSE;
    }
    CryptDestroyKey(k);
    kp->kpi.pwszContainerName = kp->container;
    kp->kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kp->kpi.dwProvType = PROV_RSA_AES;
    kp->kpi.dwKeySpec = AT_KEYEXCHANGE;
    return TRUE;
}

static void free_key(KeyPair *kp)
{
    if (kp->prov) {
        CryptReleaseContext(kp->prov, 0);
        kp->prov = 0;
    }
}

static KeyPair g_shared_keys[2];
static BOOL g_shared_keys_init[2];

static KeyPair *shared_key(int idx)
{
    if (!g_shared_keys_init[idx]) {
        WCHAR name[32];
        swprintf(name, 32, L"nh_d5_shared_k%d", idx);
        g_shared_keys_init[idx] = make_key(&g_shared_keys[idx], name);
    }
    return g_shared_keys_init[idx] ? &g_shared_keys[idx] : NULL;
}

static void free_shared_keys(void)
{
    for (int i = 0; i < 2; i++) {
        if (g_shared_keys_init[i]) {
            free_key(&g_shared_keys[i]);
            g_shared_keys_init[i] = FALSE;
        }
    }
}

static CERT_NAME_BLOB make_dn(const char *str, BYTE *buf, DWORD cap)
{
    DWORD n = cap;
    CERT_NAME_BLOB b = { 0, NULL };
    if (CertStrToNameA(X509_ASN_ENCODING, str, CERT_X500_NAME_STR, NULL, buf, &n, NULL)) {
        b.cbData = n;
        b.pbData = buf;
    }
    return b;
}

static PCCERT_CONTEXT make_self_ca(KeyPair *kp, const char *cn)
{
    BYTE dn[128];
    CERT_NAME_BLOB nb = make_dn(cn, dn, sizeof dn);
    if (!nb.pbData) return NULL;
    BYTE is_ca[] = { 0x30, 3, 1, 1, 0xFF };
    CERT_EXTENSION ext = { (char *)szOID_BASIC_CONSTRAINTS2, TRUE, { sizeof is_ca, is_ca } };
    CERT_EXTENSIONS exts = { 1, &ext };
    return CertCreateSelfSignCertificate(kp->prov, &nb, 0, &kp->kpi, NULL, NULL, NULL, &exts);
}

static PCCERT_CONTEXT sign_cert(KeyPair *issuer_kp, PCCERT_CONTEXT issuer_cert,
                                KeyPair *subj_kp, const char *subj_cn,
                                BOOL is_ca_cert, const WCHAR *san_dns, BOOL san_loopback_ip,
                                BYTE serial_byte)
{
    BYTE subj_dn[128], pub[1024], bc_der[] = { 0x30, 3, 1, 1, 0xFF }, san_der[256], der[4096];
    BYTE null_params[] = { 5, 0 };
    BYTE serial[2] = { 0x01, serial_byte };
    DWORD npub = sizeof pub, nder = sizeof der;
    CERT_NAME_BLOB snb = make_dn(subj_cn, subj_dn, sizeof subj_dn);
    if (!snb.pbData) return NULL;
    if (!CryptExportPublicKeyInfo(subj_kp->prov, AT_KEYEXCHANGE, X509_ASN_ENCODING, (CERT_PUBLIC_KEY_INFO *)pub, &npub))
        return NULL;

    CERT_EXTENSION exts[2];
    DWORD nexts = 0;
    if (is_ca_cert) {
        exts[nexts].pszObjId = (char *)szOID_BASIC_CONSTRAINTS2;
        exts[nexts].fCritical = TRUE;
        exts[nexts].Value.cbData = sizeof bc_der;
        exts[nexts].Value.pbData = bc_der;
        nexts++;
    } else if (san_dns || san_loopback_ip) {
        CERT_ALT_NAME_ENTRY entries[3];
        DWORD nent = 0;
        BYTE ip4[4] = { 127, 0, 0, 1 };
        if (san_dns) {
            entries[nent].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
            entries[nent].pwszDNSName = (LPWSTR)san_dns;
            nent++;
        }
        if (san_loopback_ip) {
            entries[nent].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
            entries[nent].pwszDNSName = (LPWSTR)L"localhost";
            nent++;
            entries[nent].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
            entries[nent].IPAddress.cbData = 4;
            entries[nent].IPAddress.pbData = ip4;
            nent++;
        }
        CERT_ALT_NAME_INFO ani = { nent, entries };
        DWORD nsan = sizeof san_der;
        if (!CryptEncodeObject(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &ani, san_der, &nsan))
            return NULL;
        exts[nexts].pszObjId = (char *)szOID_SUBJECT_ALT_NAME2;
        exts[nexts].fCritical = FALSE;
        exts[nexts].Value.cbData = nsan;
        exts[nexts].Value.pbData = san_der;
        nexts++;
    }

    CRYPT_ALGORITHM_IDENTIFIER alg = { (char *)szOID_RSA_SHA256RSA, { sizeof null_params, null_params } };
    CERT_INFO ci;
    memset(&ci, 0, sizeof ci);
    ci.dwVersion = CERT_V3;
    ci.SerialNumber.cbData = sizeof serial;
    ci.SerialNumber.pbData = serial;
    ci.SignatureAlgorithm = alg;
    ci.Issuer = issuer_cert->pCertInfo->Subject;
    ci.NotBefore = issuer_cert->pCertInfo->NotBefore;
    ci.NotAfter = issuer_cert->pCertInfo->NotAfter;
    ci.Subject = snb;
    ci.SubjectPublicKeyInfo = *(CERT_PUBLIC_KEY_INFO *)pub;
    ci.cExtension = nexts;
    ci.rgExtension = nexts ? exts : NULL;
    if (!CryptSignAndEncodeCertificate(issuer_kp->prov, AT_KEYEXCHANGE, X509_ASN_ENCODING,
                                       X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, der, &nder))
        return NULL;
    PCCERT_CONTEXT c = CertCreateCertificateContext(X509_ASN_ENCODING, der, nder);
    if (c && !CertSetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, 0, &subj_kp->kpi)) {
        CertFreeCertificateContext(c);
        return NULL;
    }
    return c;
}

static int count_store_certs(HCERTSTORE st)
{
    if (!st) return 0;
    int n = 0;
    PCCERT_CONTEXT cur = NULL;
    while ((cur = CertEnumCertificatesInStore(st, cur)) != NULL) n++;
    return n;
}

/* ---------------- Helper: Schannel handshake loop ---------------- */
static SECURITY_STATUS schannel_handshake(CredHandle *cli_cred, CredHandle *srv_cred,
                                          const WCHAR *target, ULONG cli_req, ULONG srv_req,
                                          CtxtHandle *cli_ctx, CtxtHandle *srv_ctx,
                                          const char *alpn_str)
{
    BYTE c2s[32768], s2c[32768];
    DWORD c2s_len = 0, s2c_len = 0;
    BOOL cli_init = FALSE, srv_init = FALSE, cli_done = FALSE, srv_done = FALSE;
    SECURITY_STATUS stc = SEC_I_CONTINUE_NEEDED, sts = SEC_I_CONTINUE_NEEDED;
    TimeStamp ts;
    ULONG attr = 0;

    BYTE alpn_buf[64];
    DWORD alpn_buf_len = 0;
    if (alpn_str) {
        size_t al = strlen(alpn_str);
        uint32_t ext_len = (uint32_t)(6 + 1 + al);
        uint32_t ext_type = 2; /* ALPN */
        uint16_t list_len = (uint16_t)(1 + al);
        memcpy(alpn_buf + 0, &ext_len, 4);
        memcpy(alpn_buf + 4, &ext_type, 4);
        memcpy(alpn_buf + 8, &list_len, 2);
        alpn_buf[10] = (BYTE)al;
        memcpy(alpn_buf + 11, alpn_str, al);
        alpn_buf_len = (DWORD)(11 + al);
    }

    for (int round = 0; round < 16 && (!cli_done || !srv_done); round++) {
        if (!cli_done) {
            SecBuffer ib[3] = {
                { s2c_len, SECBUFFER_TOKEN, s2c_len ? s2c : NULL },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            DWORD nib = s2c_len ? 2 : 0;
            if (!cli_init && alpn_buf_len) {
                ib[0].cbBuffer = alpn_buf_len;
                ib[0].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
                ib[0].pvBuffer = alpn_buf;
                nib = 1;
            }
            SecBufferDesc id = { SECBUFFER_VERSION, nib, ib };
            SecBuffer ob = { sizeof c2s, SECBUFFER_TOKEN, c2s };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            stc = InitializeSecurityContextW(cli_cred, cli_init ? cli_ctx : NULL, (WCHAR *)target,
                                             cli_req, 0, 0, nib ? &id : NULL, 0,
                                             cli_ctx, &od, &attr, &ts);
            s2c_len = 0;
            if (stc < 0) {
                if (cli_init) DeleteSecurityContext(cli_ctx);
                if (srv_init) DeleteSecurityContext(srv_ctx);
                return stc;
            }
            cli_init = TRUE;
            c2s_len = ob.cbBuffer;
            if (stc == SEC_E_OK) cli_done = TRUE;
        }
        if (!srv_done && (c2s_len > 0 || !srv_init)) {
            SecBuffer ib[3] = {
                { c2s_len, SECBUFFER_TOKEN, c2s },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            DWORD nib = 2;
            if (!srv_init && alpn_buf_len) {
                ib[2].cbBuffer = alpn_buf_len;
                ib[2].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
                ib[2].pvBuffer = alpn_buf;
                nib = 3;
            }
            SecBufferDesc id = { SECBUFFER_VERSION, nib, ib };
            SecBuffer ob = { sizeof s2c, SECBUFFER_TOKEN, s2c };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            sts = AcceptSecurityContext(srv_cred, srv_init ? srv_ctx : NULL, &id,
                                        srv_req, 0, srv_ctx, &od, &attr, &ts);
            c2s_len = 0;
            if (sts < 0) {
                if (cli_init) DeleteSecurityContext(cli_ctx);
                if (srv_init) DeleteSecurityContext(srv_ctx);
                return sts;
            }
            srv_init = TRUE;
            s2c_len = ob.cbBuffer;
            if (sts == SEC_E_OK) srv_done = TRUE;
        }
    }
    return (cli_done && srv_done) ? SEC_E_OK : SEC_E_INTERNAL_ERROR;
}

/* ================================================================== NH-45 */
static void build_ex2(BYTE *buf, size_t cap, const WCHAR *user, const WCHAR *dom, const WCHAR *pwd, ULONG flags)
{
    memset(buf, 0, cap);
    T_AUTH_ID_EX2 *h = (T_AUTH_ID_EX2 *)buf;
    h->Version = 0x201u;
    h->cbHeaderLength = sizeof(T_AUTH_ID_EX2);
    h->Flags = flags;
    size_t off = sizeof(T_AUTH_ID_EX2);
    if (user) {
        USHORT len = (USHORT)(wcslen(user) * 2);
        h->UserOffset = (ULONG)off;
        h->UserLength = len;
        memcpy(buf + off, user, len);
        off += len + 2;
    }
    if (dom) {
        USHORT len = (USHORT)(wcslen(dom) * 2);
        h->DomainOffset = (ULONG)off;
        h->DomainLength = len;
        memcpy(buf + off, dom, len);
        off += len + 2;
    }
    if (pwd) {
        USHORT len = (USHORT)(wcslen(pwd) * 2);
        h->PackedCredentialsOffset = (ULONG)off;
        h->PackedCredentialsLength = len;
        memcpy(buf + off, pwd, len);
        off += len + 2;
    }
    h->cbStructureLength = (ULONG)off;
}

static void test_nh45_ex2_ntlm(void)
{
    HMODULE sec = LoadLibraryA("secur32.dll");
    CHECK(sec != NULL, "NH-45 LoadLibraryA(secur32)");
    if (!sec) return;
    typedef SECURITY_STATUS (WINAPI *enc_t)(const WCHAR *, const WCHAR *, const WCHAR *, void **);
    typedef SECURITY_STATUS (WINAPI *mar_t)(void *, ULONG *, char **);
    typedef SECURITY_STATUS (WINAPI *unm_t)(ULONG, char *, void **);
    typedef void (WINAPI *free_id_t)(void *);
    enc_t pEnc = (enc_t)(void *)GetProcAddress(sec, "SspiEncodeStringsAsAuthIdentity");
    mar_t pMar = (mar_t)(void *)GetProcAddress(sec, "SspiMarshalAuthIdentity");
    unm_t pUnm = (unm_t)(void *)GetProcAddress(sec, "SspiUnmarshalAuthIdentity");
    free_id_t pFreeId = (free_id_t)(void *)GetProcAddress(sec, "SspiFreeAuthIdentity");
    CHECK(pEnc && pMar && pUnm && pFreeId, "NH-45 SSPI auth identity exports");

    /* 1. Direct EX2 (0x201) -> Marshal -> Unmarshal -> AcquireCredentialsHandle(NTLM & Negotiate) */
    BYTE ex2_raw[512];
    build_ex2(ex2_raw, sizeof ex2_raw, L"nh45user", L"NH45DOM", L"Nh45Secret!", 2 /* UNICODE */);
    ULONG mlen = 0;
    char *mbytes = NULL;
    void *unm_ex2 = NULL;
    CHECK(pMar(ex2_raw, &mlen, &mbytes) == SEC_E_OK && mbytes && mlen >= sizeof(T_AUTH_ID_EX2), "NH-45 Marshal EX2");
    CHECK(pUnm(mlen, mbytes, &unm_ex2) == SEC_E_OK && unm_ex2 != NULL, "NH-45 Unmarshal EX2");
    if (mbytes) LocalFree(mbytes);

    const WCHAR *pkgs[2] = { L"NTLM", L"Negotiate" };
    for (int p = 0; p < 2; p++) {
        CredHandle ccred, scred;
        TimeStamp ts;
        SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (WCHAR *)pkgs[p], SECPKG_CRED_OUTBOUND,
                                                       NULL, unm_ex2, NULL, NULL, &ccred, &ts);
        CHECK(st == SEC_E_OK, "NH-45 AcquireCredentialsHandle(%ls, EX2) st=0x%lx", pkgs[p], (unsigned long)st);
        if (st == SEC_E_OK) {
            SecPkgCredentials_NamesW names = { NULL };
            CHECK(QueryCredentialsAttributesW(&ccred, SECPKG_CRED_ATTR_NAMES, &names) == SEC_E_OK &&
                  names.sUserName && wcscmp(names.sUserName, L"NH45DOM\\nh45user") == 0,
                  "NH-45 %ls EX2 names='%ls'", pkgs[p], names.sUserName ? names.sUserName : L"(null)");
            if (names.sUserName) FreeContextBuffer(names.sUserName);

            /* Full remote NTLMv2 Type 2 -> Type 3 proves EX2 NT hash was computed (NH-45) */
            CtxtHandle cctx;
            BYTE t1[4096], t3[4096];
            SecBuffer b1 = { sizeof t1, SECBUFFER_TOKEN, t1 }, b3 = { sizeof t3, SECBUFFER_TOKEN, t3 };
            SecBufferDesc d1 = { SECBUFFER_VERSION, 1, &b1 }, d3 = { SECBUFFER_VERSION, 1, &b3 };
            ULONG ca = 0;
            SECURITY_STATUS s1 = InitializeSecurityContextW(&ccred, NULL, (WCHAR *)L"HTTP/nh45.local",
                ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT,
                0, SECURITY_NATIVE_DREP, NULL, 0, &cctx, &d1, &ca, &ts);
            CHECK(s1 == SEC_I_CONTINUE_NEEDED && b1.cbBuffer >= 40, "NH-45 %ls EX2 Stage 1 s1=0x%lx", pkgs[p], (unsigned long)s1);
            if (p == 0 && s1 == SEC_I_CONTINUE_NEEDED) {
                /* Craft a non-loopback Type 2 challenge with ESS + TargetInfo -> requires cr->has_nt_hash */
                BYTE chg[72];
                memset(chg, 0, sizeof chg);
                memcpy(chg, "NTLMSSP\0", 8);
                chg[8] = 2; /* Type 2 */
                DWORD cfl = 0x60880031u; /* UNICODE|SIGN|SEAL|ESS|TARGET_INFO|128|KEY_EXCH */
                memcpy(chg + 20, &cfl, 4);
                for (int i = 0; i < 8; i++) chg[24 + i] = (BYTE)(0x51 + i);
                WORD tilen = 16; DWORD tioff = 56;
                memcpy(chg + 40, &tilen, 2); memcpy(chg + 42, &tilen, 2); memcpy(chg + 44, &tioff, 4);
                chg[56] = 7; chg[58] = 8; /* MsvAvTimestamp */
                chg[60] = 0x11; chg[64] = 0x01; chg[65] = 0xDB;
                SecBuffer ib = { sizeof chg, SECBUFFER_TOKEN, chg };
                SecBufferDesc id = { SECBUFFER_VERSION, 1, &ib };
                SECURITY_STATUS s3 = InitializeSecurityContextW(&ccred, &cctx, (WCHAR *)L"HTTP/nh45.local",
                    ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT,
                    0, SECURITY_NATIVE_DREP, &id, 0, &cctx, &d3, &ca, &ts);
                CHECK(s3 == SEC_E_OK && b3.cbBuffer >= 88,
                      "NH-45 NTLM EX2 remote NTLMv2 Type 3 (proves NT hash computed) s3=0x%lx len=%lu",
                      (unsigned long)s3, (unsigned long)b3.cbBuffer);
            }
            if (s1 >= 0) DeleteSecurityContext(&cctx);

            /* Also test loopback NTLM/Negotiate handshake + sign/verify */
            st = AcquireCredentialsHandleW(NULL, (WCHAR *)pkgs[p], SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &scred, &ts);
            CHECK(st == SEC_E_OK, "NH-45 inbound %ls", pkgs[p]);
            if (st == SEC_E_OK) {
                CtxtHandle lc, ls;
                BYTE lt1[4096], lt2[4096], lt3[4096];
                SecBuffer lb1 = { sizeof lt1, SECBUFFER_TOKEN, lt1 }, lb2 = { sizeof lt2, SECBUFFER_TOKEN, lt2 }, lb3 = { sizeof lt3, SECBUFFER_TOKEN, lt3 };
                SecBufferDesc ld1 = { SECBUFFER_VERSION, 1, &lb1 }, ld2 = { SECBUFFER_VERSION, 1, &lb2 }, ld3 = { SECBUFFER_VERSION, 1, &lb3 };
                ULONG lca = 0, lsa = 0;
                SECURITY_STATUS ls1 = InitializeSecurityContextW(&ccred, NULL, (WCHAR *)L"nh45/srv",
                    ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT,
                    0, SECURITY_NATIVE_DREP, NULL, 0, &lc, &ld1, &lca, &ts);
                SECURITY_STATUS ls2 = AcceptSecurityContext(&scred, NULL, &ld1, ASC_REQ_INTEGRITY | ASC_REQ_CONFIDENTIALITY,
                    SECURITY_NATIVE_DREP, &ls, &ld2, &lsa, &ts);
                SECURITY_STATUS ls3 = InitializeSecurityContextW(&ccred, &lc, (WCHAR *)L"nh45/srv",
                    ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT,
                    0, SECURITY_NATIVE_DREP, &ld2, 0, &lc, &ld3, &lca, &ts);
                SECURITY_STATUS ls4 = AcceptSecurityContext(&scred, &ls, &ld3, ASC_REQ_INTEGRITY | ASC_REQ_CONFIDENTIALITY,
                    SECURITY_NATIVE_DREP, &ls, NULL, &lsa, &ts);
                CHECK(ls1 == SEC_I_CONTINUE_NEEDED && ls2 == SEC_I_CONTINUE_NEEDED && ls3 == SEC_E_OK && ls4 == SEC_E_OK,
                      "NH-45 %ls EX2 loopback handshake ls1=0x%lx ls2=0x%lx ls3=0x%lx ls4=0x%lx",
                      pkgs[p], (unsigned long)ls1, (unsigned long)ls2, (unsigned long)ls3, (unsigned long)ls4);
                if (ls1 >= 0) DeleteSecurityContext(&lc);
                if (ls2 >= 0) DeleteSecurityContext(&ls);
                FreeCredentialsHandle(&scred);
            }
            FreeCredentialsHandle(&ccred);
        }
    }
    if (unm_ex2) pFreeId(unm_ex2);

    /* 2. SspiEncodeStringsAsAuthIdentity -> Marshal -> Unmarshal parity */
    void *enc_id = NULL, *unm_ex1 = NULL;
    CHECK(pEnc(L"encuser", L"ENCDOM", L"EncPass!", &enc_id) == SEC_E_OK && enc_id != NULL, "NH-45 SspiEncodeStringsAsAuthIdentity");
    mlen = 0; mbytes = NULL;
    CHECK(pMar(enc_id, &mlen, &mbytes) == SEC_E_OK && mbytes, "NH-45 Marshal EX1");
    CHECK(pUnm(mlen, mbytes, &unm_ex1) == SEC_E_OK && unm_ex1, "NH-45 Unmarshal EX1");
    if (mbytes) LocalFree(mbytes);
    CredHandle c1;
    TimeStamp ts;
    CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, unm_ex1, NULL, NULL, &c1, &ts) == SEC_E_OK,
          "NH-45 AcquireCredentialsHandle(EX1)");
    SecPkgCredentials_NamesW n1 = { NULL };
    CHECK(QueryCredentialsAttributesW(&c1, SECPKG_CRED_ATTR_NAMES, &n1) == SEC_E_OK &&
          n1.sUserName && wcscmp(n1.sUserName, L"ENCDOM\\encuser") == 0, "NH-45 EX1 names");
    if (n1.sUserName) FreeContextBuffer(n1.sUserName);
    FreeCredentialsHandle(&c1);
    pFreeId(enc_id);
    pFreeId(unm_ex1);
}

/* ================================================================== NH-46 */
static void test_nh46_hrootstore(void)
{
    KeyPair *kpA = shared_key(0), *kpB = shared_key(1), *kpSrv = shared_key(1);
    CHECK(kpA && kpB && kpSrv, "NH-46 keys");
    if (!kpA || !kpB || !kpSrv) return;
    PCCERT_CONTEXT caA = make_self_ca(kpA, "CN=NH46 Private Root A");
    PCCERT_CONTEXT caB = make_self_ca(kpB, "CN=NH46 Private Root B");
    PCCERT_CONTEXT srv = (caA) ? sign_cert(kpA, caA, kpSrv, "CN=nh46.local", FALSE, L"nh46.local", FALSE, 0x11) : NULL;
    CHECK(caA && caB && srv, "NH-46 certs");
    if (!caA || !caB || !srv) return;

    HCERTSTORE stA = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    HCERTSTORE stB = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(stA && stB &&
          CertAddCertificateContextToStore(stA, caA, CERT_STORE_ADD_ALWAYS, NULL) &&
          CertAddCertificateContextToStore(stB, caB, CERT_STORE_ADD_ALWAYS, NULL), "NH-46 memory root stores");

    /* Server credential with hRootStore = stA (for ASC_REQ_MUTUAL_AUTH issuer list) */
    SCHANNEL_CRED sc4;
    memset(&sc4, 0, sizeof sc4);
    sc4.dwVersion = SCHANNEL_CRED_VERSION;
    sc4.cCreds = 1;
    sc4.paCred = &srv;
    sc4.hRootStore = stA;
    sc4.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    CredHandle srv_cred;
    TimeStamp ts;
    CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc4, NULL, NULL, &srv_cred, &ts) == SEC_E_OK,
          "NH-46 server AcquireCredentialsHandle");

    /* v4 SCHANNEL_CRED: trusted stA succeeds WITHOUT MANUAL_CRED_VALIDATION; wrong stB fails SEC_E_UNTRUSTED_ROOT */
    SCHANNEL_CRED cc4;
    memset(&cc4, 0, sizeof cc4);
    cc4.dwVersion = SCHANNEL_CRED_VERSION;
    cc4.hRootStore = stA;
    cc4.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    CredHandle cli4_ok, cli4_bad;
    CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc4, NULL, NULL, &cli4_ok, &ts) == SEC_E_OK,
          "NH-46 v4 Acquire(stA)");
    cc4.hRootStore = stB;
    CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc4, NULL, NULL, &cli4_bad, &ts) == SEC_E_OK,
          "NH-46 v4 Acquire(stB)");

    CtxtHandle cctx, sctx;
    SECURITY_STATUS st = schannel_handshake(&cli4_ok, &srv_cred, L"nh46.local",
                                            ISC_REQ_STREAM | ISC_REQ_USE_SUPPLIED_CREDS,
                                            ASC_REQ_STREAM | ASC_REQ_MUTUAL_AUTH, &cctx, &sctx, NULL);
    CHECK(st == SEC_E_OK, "NH-46 v4 hRootStore(stA) handshake st=0x%lx", (unsigned long)st);
    if (st == SEC_E_OK) {
        /* Verify server advertised caA via SSL_CTX_set_client_CA_list -> SECPKG_ATTR_ISSUER_LIST_EX */
        SecPkgContext_IssuerListInfoEx il = { NULL, 0 };
        SECURITY_STATUS qst = QueryContextAttributesW(&cctx, SECPKG_ATTR_ISSUER_LIST_EX, &il);
        CHECK(qst == SEC_E_OK && il.cIssuers >= 1 && il.aIssuers != NULL,
              "NH-46 server advertised hRootStore CA list qst=0x%lx cIssuers=%lu", (unsigned long)qst, (unsigned long)il.cIssuers);
        if (il.aIssuers) FreeContextBuffer(il.aIssuers);
        DeleteSecurityContext(&cctx);
        DeleteSecurityContext(&sctx);
    }

    st = schannel_handshake(&cli4_bad, &srv_cred, L"nh46.local",
                            ISC_REQ_STREAM | ISC_REQ_USE_SUPPLIED_CREDS,
                            ASC_REQ_STREAM, &cctx, &sctx, NULL);
    CHECK(st == SEC_E_UNTRUSTED_ROOT, "NH-46 v4 hRootStore(stB) rejected st=0x%lx", (unsigned long)st);

    /* v5 SCH_CREDENTIALS: trusted stA succeeds, untrusted stB fails SEC_E_UNTRUSTED_ROOT */
    T_SCH_CREDS_V5 cc5;
    memset(&cc5, 0, sizeof cc5);
    cc5.dwVersion = 5;
    cc5.hRootStore = stA;
    CredHandle cli5_ok, cli5_bad;
    CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc5, NULL, NULL, &cli5_ok, &ts) == SEC_E_OK,
          "NH-46 v5 Acquire(stA)");
    cc5.hRootStore = stB;
    CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc5, NULL, NULL, &cli5_bad, &ts) == SEC_E_OK,
          "NH-46 v5 Acquire(stB)");

    st = schannel_handshake(&cli5_ok, &srv_cred, L"nh46.local",
                            ISC_REQ_STREAM | ISC_REQ_USE_SUPPLIED_CREDS,
                            ASC_REQ_STREAM, &cctx, &sctx, NULL);
    CHECK(st == SEC_E_OK, "NH-46 v5 hRootStore(stA) handshake st=0x%lx", (unsigned long)st);
    if (st == SEC_E_OK) { DeleteSecurityContext(&cctx); DeleteSecurityContext(&sctx); }

    st = schannel_handshake(&cli5_bad, &srv_cred, L"nh46.local",
                            ISC_REQ_STREAM | ISC_REQ_USE_SUPPLIED_CREDS,
                            ASC_REQ_STREAM, &cctx, &sctx, NULL);
    CHECK(st == SEC_E_UNTRUSTED_ROOT, "NH-46 v5 hRootStore(stB) rejected st=0x%lx", (unsigned long)st);

    FreeCredentialsHandle(&cli4_ok);
    FreeCredentialsHandle(&cli4_bad);
    FreeCredentialsHandle(&cli5_ok);
    FreeCredentialsHandle(&cli5_bad);
    FreeCredentialsHandle(&srv_cred);
    CertCloseStore(stA, 0);
    CertCloseStore(stB, 0);
    CertFreeCertificateContext(srv);
    CertFreeCertificateContext(caA);
    CertFreeCertificateContext(caB);
}

/* ================================================================== NH-47 */
static BOOL ntlm_seal_unseal(CtxtHandle *sender, CtxtHandle *receiver, const char *msg)
{
    BYTE tok[64];
    BYTE data[128];
    DWORD len = (DWORD)strlen(msg);
    memcpy(data, msg, len);
    SecBuffer sb[2] = { { sizeof tok, SECBUFFER_TOKEN, tok }, { len, SECBUFFER_DATA, data } };
    SecBufferDesc sd = { SECBUFFER_VERSION, 2, sb };
    if (EncryptMessage(sender, 0, &sd, 0) != SEC_E_OK) return FALSE;
    ULONG qop = 0;
    if (DecryptMessage(receiver, &sd, 0, &qop) != SEC_E_OK) return FALSE;
    return sb[1].cbBuffer == len && memcmp(data, msg, len) == 0;
}

static void test_nh47_export_import(void)
{
    /* 1. NTLM ExportSecurityContext -> pToken + RESET_NEW + normal round-trip */
    CredHandle cc, sc;
    TimeStamp ts;
    CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &cc, &ts) == SEC_E_OK &&
          AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &sc, &ts) == SEC_E_OK,
          "NH-47 NTLM creds");
    CtxtHandle cctx, sctx;
    BYTE t1[4096], t2[4096], t3[4096];
    SecBuffer b1 = { sizeof t1, SECBUFFER_TOKEN, t1 }, b2 = { sizeof t2, SECBUFFER_TOKEN, t2 }, b3 = { sizeof t3, SECBUFFER_TOKEN, t3 };
    SecBufferDesc d1 = { SECBUFFER_VERSION, 1, &b1 }, d2 = { SECBUFFER_VERSION, 1, &b2 }, d3 = { SECBUFFER_VERSION, 1, &b3 };
    ULONG ca = 0, sa = 0;
    CHECK(InitializeSecurityContextW(&cc, NULL, (WCHAR *)L"nh47/srv", ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY,
                                     0, SECURITY_NATIVE_DREP, NULL, 0, &cctx, &d1, &ca, &ts) == SEC_I_CONTINUE_NEEDED &&
          AcceptSecurityContext(&sc, NULL, &d1, ASC_REQ_INTEGRITY | ASC_REQ_CONFIDENTIALITY,
                                SECURITY_NATIVE_DREP, &sctx, &d2, &sa, &ts) == SEC_I_CONTINUE_NEEDED &&
          InitializeSecurityContextW(&cc, &cctx, (WCHAR *)L"nh47/srv", ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY,
                                     0, SECURITY_NATIVE_DREP, &d2, 0, &cctx, &d3, &ca, &ts) == SEC_E_OK &&
          AcceptSecurityContext(&sc, &sctx, &d3, ASC_REQ_INTEGRITY | ASC_REQ_CONFIDENTIALITY,
                                SECURITY_NATIVE_DREP, &sctx, NULL, &sa, &ts) == SEC_E_OK,
          "NH-47 NTLM handshake");

    /* Advance sequence/keystream before exporting */
    CHECK(ntlm_seal_unseal(&cctx, &sctx, "pre-export-msg-1"), "NH-47 pre-export seal 1");
    CHECK(ntlm_seal_unseal(&cctx, &sctx, "pre-export-msg-2"), "NH-47 pre-export seal 2");

    /* Export BOTH with pToken != NULL and SECPKG_CONTEXT_EXPORT_RESET_NEW */
    SecBuffer pc = { 0, 0, NULL }, ps = { 0, 0, NULL };
    HANDLE tc = NULL, ts_tok = NULL;
    CHECK(ExportSecurityContext(&cctx, SECPKG_CONTEXT_EXPORT_RESET_NEW, &pc, &tc) == SEC_E_OK &&
          pc.pvBuffer && pc.cbBuffer > 0 && tc != NULL, "NH-47 Export client RESET_NEW + pToken");
    CHECK(ExportSecurityContext(&sctx, SECPKG_CONTEXT_EXPORT_RESET_NEW, &ps, &ts_tok) == SEC_E_OK &&
          ps.pvBuffer && ps.cbBuffer > 0 && ts_tok != NULL, "NH-47 Export server RESET_NEW + pToken");

    TOKEN_TYPE ttype = 0;
    DWORD tlen = 0;
    CHECK(tc && GetTokenInformation(tc, TokenType, &ttype, sizeof ttype, &tlen) && ttype == TokenImpersonation,
          "NH-47 exported pToken is valid impersonation token");

    CtxtHandle ic, is;
    CHECK(ImportSecurityContextW((WCHAR *)L"NTLM", &pc, tc, &ic) == SEC_E_OK, "NH-47 Import client RESET_NEW");
    CHECK(ImportSecurityContextW((WCHAR *)L"NTLM", &ps, ts_tok, &is) == SEC_E_OK, "NH-47 Import server RESET_NEW");
    CHECK(ntlm_seal_unseal(&ic, &is, "post-reset-msg-1"), "NH-47 post-RESET_NEW Encrypt/Decrypt 1");
    CHECK(ntlm_seal_unseal(&is, &ic, "post-reset-reply-1"), "NH-47 post-RESET_NEW reverse Encrypt/Decrypt");

    HANDLE qtok = NULL;
    CHECK(QuerySecurityContextToken(&ic, &qtok) == SEC_E_OK && qtok != NULL, "NH-47 QuerySecurityContextToken on imported ctx");
    if (qtok) CloseHandle(qtok);

    /* Export WITHOUT RESET_NEW preserves live seq/keystream */
    SecBuffer pc2 = { 0, 0, NULL }, ps2 = { 0, 0, NULL };
    CHECK(ExportSecurityContext(&cctx, 0, &pc2, NULL) == SEC_E_OK &&
          ExportSecurityContext(&sctx, 0, &ps2, NULL) == SEC_E_OK, "NH-47 Export without RESET_NEW");
    CtxtHandle ic2, is2;
    CHECK(ImportSecurityContextW((WCHAR *)L"NTLM", &pc2, NULL, &ic2) == SEC_E_OK &&
          ImportSecurityContextW((WCHAR *)L"NTLM", &ps2, NULL, &is2) == SEC_E_OK, "NH-47 Import without RESET_NEW");
    CHECK(ntlm_seal_unseal(&ic2, &is2, "post-export-cont-msg"), "NH-47 post-export continuation Encrypt/Decrypt");

    FreeContextBuffer(pc.pvBuffer); FreeContextBuffer(ps.pvBuffer);
    FreeContextBuffer(pc2.pvBuffer); FreeContextBuffer(ps2.pvBuffer);
    if (tc) CloseHandle(tc);
    if (ts_tok) CloseHandle(ts_tok);
    DeleteSecurityContext(&ic); DeleteSecurityContext(&is);
    DeleteSecurityContext(&ic2); DeleteSecurityContext(&is2);
    DeleteSecurityContext(&cctx); DeleteSecurityContext(&sctx);
    FreeCredentialsHandle(&cc); FreeCredentialsHandle(&sc);

    /* 1b. Real MS-NLMP (ntlm_remote) RC4 keystream RESET_NEW parity test */
    {
        BYTE ex2[512];
        build_ex2(ex2, sizeof ex2, L"rc4user", L"RC4DOM", L"Rc4Pass!", 2);
        CredHandle rc;
        CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, ex2, NULL, NULL, &rc, &ts) == SEC_E_OK,
              "NH-47 RC4 NTLM cred");
        CtxtHandle rctx;
        BYTE m1[4096], m3[4096];
        SecBuffer mb1 = { sizeof m1, SECBUFFER_TOKEN, m1 }, mb3 = { sizeof m3, SECBUFFER_TOKEN, m3 };
        SecBufferDesc md1 = { SECBUFFER_VERSION, 1, &mb1 }, md3 = { SECBUFFER_VERSION, 1, &mb3 };
        ULONG ra = 0;
        CHECK(InitializeSecurityContextW(&rc, NULL, (WCHAR *)L"HTTP/rc4.local",
              ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT,
              0, SECURITY_NATIVE_DREP, NULL, 0, &rctx, &md1, &ra, &ts) == SEC_I_CONTINUE_NEEDED, "NH-47 RC4 Stage 1");
        BYTE chg[72];
        memset(chg, 0, sizeof chg);
        memcpy(chg, "NTLMSSP\0", 8);
        chg[8] = 2;
        DWORD cfl = 0x60880031u;
        memcpy(chg + 20, &cfl, 4);
        for (int i = 0; i < 8; i++) chg[24 + i] = (BYTE)(0x71 + i);
        WORD tilen = 16; DWORD tioff = 56;
        memcpy(chg + 40, &tilen, 2); memcpy(chg + 42, &tilen, 2); memcpy(chg + 44, &tioff, 4);
        chg[56] = 7; chg[58] = 8; chg[60] = 0x22; chg[64] = 0x01; chg[65] = 0xDB;
        SecBuffer ib = { sizeof chg, SECBUFFER_TOKEN, chg };
        SecBufferDesc id = { SECBUFFER_VERSION, 1, &ib };
        CHECK(InitializeSecurityContextW(&rc, &rctx, (WCHAR *)L"HTTP/rc4.local",
              ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT,
              0, SECURITY_NATIVE_DREP, &id, 0, &rctx, &md3, &ra, &ts) == SEC_E_OK, "NH-47 RC4 Stage 2");

        /* Snapshot fresh state (seq=0, fresh RC4 S-box) */
        SecBuffer pf = { 0, 0, NULL };
        CHECK(ExportSecurityContext(&rctx, 0, &pf, NULL) == SEC_E_OK && pf.pvBuffer, "NH-47 RC4 export fresh");
        CtxtHandle cf;
        CHECK(ImportSecurityContextW((WCHAR *)L"NTLM", &pf, NULL, &cf) == SEC_E_OK, "NH-47 RC4 import fresh");
        BYTE tok_f[16], data_f[16] = "0123456789abcdef";
        SecBuffer sbf[2] = { { 16, SECBUFFER_TOKEN, tok_f }, { 16, SECBUFFER_DATA, data_f } };
        SecBufferDesc sdf = { SECBUFFER_VERSION, 2, sbf };
        CHECK(EncryptMessage(&cf, 0, &sdf, 0) == SEC_E_OK, "NH-47 RC4 encrypt fresh");

        /* Advance rctx RC4 keystream by 3 messages, then export with RESET_NEW */
        for (int k = 0; k < 3; k++) {
            BYTE tk[16], dk[16] = "advance-keystrm!";
            SecBuffer sbk[2] = { { 16, SECBUFFER_TOKEN, tk }, { 16, SECBUFFER_DATA, dk } };
            SecBufferDesc sdk = { SECBUFFER_VERSION, 2, sbk };
            CHECK(EncryptMessage(&rctx, 0, &sdk, 0) == SEC_E_OK, "NH-47 RC4 advance %d", k);
        }
        SecBuffer pr = { 0, 0, NULL };
        CHECK(ExportSecurityContext(&rctx, SECPKG_CONTEXT_EXPORT_RESET_NEW, &pr, NULL) == SEC_E_OK && pr.pvBuffer,
              "NH-47 RC4 export RESET_NEW");
        CtxtHandle cr_imp;
        CHECK(ImportSecurityContextW((WCHAR *)L"NTLM", &pr, NULL, &cr_imp) == SEC_E_OK, "NH-47 RC4 import RESET_NEW");
        BYTE tok_r[16], data_r[16] = "0123456789abcdef";
        SecBuffer sbr[2] = { { 16, SECBUFFER_TOKEN, tok_r }, { 16, SECBUFFER_DATA, data_r } };
        SecBufferDesc sdr = { SECBUFFER_VERSION, 2, sbr };
        CHECK(EncryptMessage(&cr_imp, 0, &sdr, 0) == SEC_E_OK, "NH-47 RC4 encrypt after RESET_NEW");
        CHECK(memcmp(data_f, data_r, 16) == 0 && memcmp(tok_f, tok_r, 16) == 0,
              "NH-47 RC4 keystream & signature after RESET_NEW match fresh seq=0 state");

        FreeContextBuffer(pf.pvBuffer); FreeContextBuffer(pr.pvBuffer);
        DeleteSecurityContext(&cf); DeleteSecurityContext(&cr_imp);
        DeleteSecurityContext(&rctx); FreeCredentialsHandle(&rc);
    }

    /* 2. Schannel DTLS 1.2 + server role + ALPN Export/Import round-trip */
    KeyPair *kp = shared_key(0);
    CHECK(kp != NULL, "NH-47 DTLS key");
    if (!kp) return;
    PCCERT_CONTEXT cert = make_self_ca(kp, "CN=nh47-dtls");
    SCHANNEL_CRED dcli, dsrv;
    memset(&dcli, 0, sizeof dcli);
    dcli.dwVersion = SCHANNEL_CRED_VERSION;
    dcli.grbitEnabledProtocols = SP_PROT_DTLS1_2_CLIENT;
    dcli.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION;
    memset(&dsrv, 0, sizeof dsrv);
    dsrv.dwVersion = SCHANNEL_CRED_VERSION;
    dsrv.cCreds = 1; dsrv.paCred = &cert;
    dsrv.grbitEnabledProtocols = SP_PROT_DTLS1_2_SERVER;
    CredHandle dc_h, ds_h;
    CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &dcli, NULL, NULL, &dc_h, &ts) == SEC_E_OK &&
          AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &dsrv, NULL, NULL, &ds_h, &ts) == SEC_E_OK,
          "NH-47 DTLS creds");
    CtxtHandle dc_ctx, ds_ctx;
    BYTE outb[4096];
    uint16_t mtu = 1100;
    SecBuffer dib = { sizeof mtu, SECBUFFER_DTLS_MTU, &mtu };
    SecBufferDesc did = { SECBUFFER_VERSION, 1, &dib };
    SecBuffer dob = { sizeof outb, SECBUFFER_TOKEN, outb };
    SecBufferDesc dod = { SECBUFFER_VERSION, 1, &dob };
    ULONG dattr = 0;
    CHECK(InitializeSecurityContextW(&dc_h, NULL, (WCHAR *)L"nh47-dtls", ISC_REQ_DATAGRAM, 0, 0, &did, 0, &dc_ctx, &dod, &dattr, &ts) == SEC_I_CONTINUE_NEEDED,
          "NH-47 DTLS ClientHello");
    SecBuffer ds_in = { dob.cbBuffer, SECBUFFER_TOKEN, outb };
    SecBufferDesc dsid = { SECBUFFER_VERSION, 1, &ds_in };
    BYTE soutb[4096];
    SecBuffer dsob = { sizeof soutb, SECBUFFER_TOKEN, soutb };
    SecBufferDesc dsod = { SECBUFFER_VERSION, 1, &dsob };
    CHECK(AcceptSecurityContext(&ds_h, NULL, &dsid, ASC_REQ_DATAGRAM, 0, &ds_ctx, &dsod, &dattr, &ts) >= 0,
          "NH-47 DTLS Accept");

    SecBuffer exp_dc = { 0, 0, NULL }, exp_ds = { 0, 0, NULL };
    CHECK(ExportSecurityContext(&dc_ctx, 0, &exp_dc, NULL) == SEC_E_OK && exp_dc.pvBuffer, "NH-47 Export DTLS client");
    CHECK(ExportSecurityContext(&ds_ctx, 0, &exp_ds, NULL) == SEC_E_OK && exp_ds.pvBuffer, "NH-47 Export DTLS server");
    CtxtHandle imp_dc, imp_ds;
    CHECK(ImportSecurityContextW((WCHAR *)UNISP_NAME_W, &exp_dc, NULL, &imp_dc) == SEC_E_OK, "NH-47 Import DTLS client");
    CHECK(ImportSecurityContextW((WCHAR *)UNISP_NAME_W, &exp_ds, NULL, &imp_ds) == SEC_E_OK, "NH-47 Import DTLS server");

    /* Verify sign key preserved on imported DTLS server context */
    BYTE msg[16] = "dtls-sig-test!!", sig[64];
    SecBuffer mb[2] = { { 15, SECBUFFER_DATA, msg }, { sizeof sig, SECBUFFER_TOKEN, sig } };
    SecBufferDesc md = { SECBUFFER_VERSION, 2, mb };
    ULONG vqop = 0;
    CHECK(MakeSignature(&ds_ctx, 3, &md, 9) == SEC_E_OK &&
          VerifySignature(&imp_ds, &md, 9, &vqop) == SEC_E_OK && vqop == 3,
          "NH-47 DTLS server export/import signature parity");

    FreeContextBuffer(exp_dc.pvBuffer); FreeContextBuffer(exp_ds.pvBuffer);
    DeleteSecurityContext(&imp_dc); DeleteSecurityContext(&imp_ds);
    DeleteSecurityContext(&dc_ctx); DeleteSecurityContext(&ds_ctx);
    FreeCredentialsHandle(&dc_h); FreeCredentialsHandle(&ds_h);
    CertFreeCertificateContext(cert);
}

/* ================================================================== NH-48 / NH-49 / NH-50 shared helpers */
static void send_all(SOCKET s, const BYTE *p, int n)
{
    int off = 0;
    while (off < n) {
        int r = send(s, (const char *)(p + off), n - off, 0);
        if (r <= 0) break;
        off += r;
    }
}

typedef struct {
    SOCKET ls;
    CredHandle srv_cred;
    BOOL require_client_cert;
    BOOL got_client_cert;
    int client_cert_store_count;
    int max_conns;
    BOOL send_http_reply;
    HANDLE conn_done_ev;
} TlsLoopSrv;

static DWORD WINAPI tls_loop_server_thread(void *arg)
{
    TlsLoopSrv *cfg = (TlsLoopSrv *)arg;
    for (int conn = 0; conn < cfg->max_conns; conn++) {
        SOCKET c = accept(cfg->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        DWORD tv = 3000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof tv);

        CtxtHandle sctx;
        BOOL has_ctx = FALSE;
        BYTE rx[32768], tx[32768];
        DWORD rx_len = 0;
        SECURITY_STATUS st = SEC_I_CONTINUE_NEEDED;
        ULONG attr = 0;
        TimeStamp ts;
        while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
            int n = recv(c, (char *)(rx + rx_len), (int)(sizeof rx - rx_len), 0);
            if (n <= 0) { st = SEC_E_INTERNAL_ERROR; break; }
            rx_len += (DWORD)n;
            SecBuffer ib[2] = { { rx_len, SECBUFFER_TOKEN, rx }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob = { sizeof tx, SECBUFFER_TOKEN, tx };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            ULONG req = ASC_REQ_STREAM | (cfg->require_client_cert ? ASC_REQ_MUTUAL_AUTH : 0);
            st = AcceptSecurityContext(&cfg->srv_cred, has_ctx ? &sctx : NULL, &id, req, 0, &sctx, &od, &attr, &ts);
            if (st == SEC_E_INCOMPLETE_MESSAGE) continue;
            if (st < 0) break;
            has_ctx = TRUE;
            if (ob.cbBuffer) send_all(c, tx, (int)ob.cbBuffer);
            if (ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer > 0) {
                memmove(rx, rx + (rx_len - ib[1].cbBuffer), ib[1].cbBuffer);
                rx_len = ib[1].cbBuffer;
            } else {
                rx_len = 0;
            }
        }
        if (st == SEC_E_OK) {
            PCCERT_CONTEXT peer = NULL;
            if (QueryContextAttributesW(&sctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &peer) == SEC_E_OK && peer) {
                cfg->got_client_cert = TRUE;
                cfg->client_cert_store_count = count_store_certs(peer->hCertStore);
                CertFreeCertificateContext(peer);
            }
            if (cfg->send_http_reply) {
                /* Wait briefly for client request or close */
                int n = recv(c, (char *)rx, sizeof rx, 0);
                if (n > 0) {
                    SecPkgContext_StreamSizes ss;
                    if (QueryContextAttributesA(&sctx, SECPKG_ATTR_STREAM_SIZES, &ss) == SEC_E_OK) {
                        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                        DWORD rlen = (DWORD)strlen(resp);
                        memcpy(tx + ss.cbHeader, resp, rlen);
                        SecBuffer eb[4] = {
                            { ss.cbHeader, SECBUFFER_STREAM_HEADER, tx },
                            { rlen, SECBUFFER_DATA, tx + ss.cbHeader },
                            { ss.cbTrailer, SECBUFFER_STREAM_TRAILER, tx + ss.cbHeader + rlen },
                            { 0, SECBUFFER_EMPTY, NULL }
                        };
                        SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
                        if (EncryptMessage(&sctx, 0, &ed, 0) == SEC_E_OK)
                            send_all(c, tx, (int)(eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer));
                    }
                }
            }
        }
        if (has_ctx) DeleteSecurityContext(&sctx);
        closesocket(c);
        if (cfg->conn_done_ev) SetEvent(cfg->conn_done_ev);
    }
    return 0;
}

/* WLDAP32 & WWSAPI callbacks for NH-48 + NH-49 */
static int g_ldap_verify_called = 0;
static int g_ldap_verify_store_certs = 0;
static int g_ldap_cli_cert_called = 0;
static PCCERT_CONTEXT g_ldap_cli_cert_src = NULL;

static BOOLEAN __cdecl ldap_verify_cb(void *ld, PCCERT_CONTEXT *ppCert)
{
    (void)ld;
    g_ldap_verify_called++;
    if (ppCert && *ppCert) {
        g_ldap_verify_store_certs = count_store_certs((*ppCert)->hCertStore);
        CertFreeCertificateContext(*ppCert);
        *ppCert = NULL;
    }
    return TRUE;
}

static BOOLEAN __cdecl ldap_client_cert_cb(void *ld, void *issuers, PCCERT_CONTEXT *ppCert)
{
    (void)ld; (void)issuers;
    g_ldap_cli_cert_called++;
    if (ppCert && g_ldap_cli_cert_src) {
        *ppCert = CertDuplicateCertificateContext(g_ldap_cli_cert_src);
        return *ppCert != NULL;
    }
    return FALSE;
}

static int g_ws_verify_called = 0;
static int g_ws_verify_store_certs = 0;
static int g_ws_get_cert_called = 0;
static PCCERT_CONTEXT g_ws_cli_cert_src = NULL;

static HRESULT CALLBACK ws_cert_val_cb(PCCERT_CONTEXT cert, void *state)
{
    (void)state;
    g_ws_verify_called++;
    if (cert) {
        g_ws_verify_store_certs = count_store_certs(cert->hCertStore);
        CertFreeCertificateContext(cert);
    }
    return S_OK;
}

static HRESULT CALLBACK ws_get_cert_cb(void *state, const void *ep, const void *hints, const void **outCert, void *err)
{
    (void)state; (void)ep; (void)hints; (void)err;
    g_ws_get_cert_called++;
    if (outCert && g_ws_cli_cert_src) {
        *outCert = CertDuplicateCertificateContext(g_ws_cli_cert_src);
        return *outCert ? S_OK : E_OUTOFMEMORY;
    }
    return E_FAIL;
}

/* ================================================================== NH-49 SASL LDAP server */
typedef struct {
    SOCKET ls;
    BOOL expect_encrypt;
    BOOL saw_wrapped_abandon;
    BOOL saw_wrapped_search;
    BOOL bind_ok;
} LdapSaslSrv;

static int recv_exact(SOCKET s, BYTE *buf, int n)
{
    int off = 0;
    while (off < n) {
        int r = recv(s, (char *)(buf + off), n - off, 0);
        if (r <= 0) return -1;
        off += r;
    }
    return off;
}

/* Minimal DER length reader for our loopback LDAP server */
static int read_ber_msg(SOCKET s, BYTE *buf, int cap)
{
    if (recv_exact(s, buf, 2) != 2) return -1;
    int pos = 2, len = 0;
    if ((buf[1] & 0x80) == 0) {
        len = buf[1];
    } else {
        int nb = buf[1] & 0x7F;
        if (nb <= 0 || nb > 3 || pos + nb > cap) return -1;
        if (recv_exact(s, buf + pos, nb) != nb) return -1;
        for (int i = 0; i < nb; i++) len = (len << 8) | buf[pos + i];
        pos += nb;
    }
    if (pos + len > cap) return -1;
    if (recv_exact(s, buf + pos, len) != len) return -1;
    return pos + len;
}

static int build_ldap_bind_resp(BYTE *out, int msgid, int res_code, const BYTE *srv_cred, int sc_len)
{
    BYTE body[4096];
    int p = 0;
    /* resultCode ENUMERATED */
    body[p++] = 0x0A; body[p++] = 0x01; body[p++] = (BYTE)res_code;
    /* matchedDN, diagnosticMessage */
    body[p++] = 0x04; body[p++] = 0x00;
    body[p++] = 0x04; body[p++] = 0x00;
    /* serverSaslCreds [7] OCTET STRING */
    if (srv_cred && sc_len > 0) {
        body[p++] = 0x87;
        if (sc_len < 128) body[p++] = (BYTE)sc_len;
        else if (sc_len < 256) { body[p++] = 0x81; body[p++] = (BYTE)sc_len; }
        else { body[p++] = 0x82; body[p++] = (BYTE)(sc_len >> 8); body[p++] = (BYTE)(sc_len & 0xFF); }
        memcpy(body + p, srv_cred, sc_len);
        p += sc_len;
    }
    BYTE inner[4200];
    int q = 0;
    inner[q++] = 0x02; inner[q++] = 0x01; inner[q++] = (BYTE)msgid;
    inner[q++] = 0x61; /* BindResponse */
    if (p < 128) inner[q++] = (BYTE)p;
    else if (p < 256) { inner[q++] = 0x81; inner[q++] = (BYTE)p; }
    else { inner[q++] = 0x82; inner[q++] = (BYTE)(p >> 8); inner[q++] = (BYTE)(p & 0xFF); }
    memcpy(inner + q, body, p);
    q += p;

    int o = 0;
    out[o++] = 0x30;
    if (q < 128) out[o++] = (BYTE)q;
    else if (q < 256) { out[o++] = 0x81; out[o++] = (BYTE)q; }
    else { out[o++] = 0x82; out[o++] = (BYTE)(q >> 8); out[o++] = (BYTE)(q & 0xFF); }
    memcpy(out + o, inner, q);
    return o + q;
}

static int build_ldap_search_done(BYTE *out, int msgid)
{
    BYTE msg[] = { 0x30, 0x0C, 0x02, 0x01, (BYTE)msgid, 0x65, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00 };
    memcpy(out, msg, sizeof msg);
    return (int)sizeof msg;
}

/* Extract last OCTET STRING payload (SASL credentials) from BindRequest */
static BOOL extract_sasl_cred_from_bind(const BYTE *buf, int len, int *out_msgid, const BYTE **cred, int *cred_len)
{
    int p = 2;
    if (buf[1] & 0x80) p += (buf[1] & 0x7F);
    if (p + 3 > len || buf[p] != 0x02) return FALSE;
    *out_msgid = buf[p + 2];
    /* Scan for "NTLMSSP\0" inside BindRequest */
    for (int i = p; i + 8 <= len; i++) {
        if (memcmp(buf + i, "NTLMSSP\0", 8) == 0) {
            /* Backtrack 2..4 bytes for OCTET STRING tag 0x04 length */
            int hdr = i - 2;
            if (hdr >= 0 && buf[hdr] == 0x04 && buf[hdr + 1] < 128) {
                *cred = buf + i;
                *cred_len = buf[hdr + 1];
                return (i + *cred_len <= len);
            }
            hdr = i - 3;
            if (hdr >= 0 && buf[hdr] == 0x04 && buf[hdr + 1] == 0x81) {
                *cred = buf + i;
                *cred_len = buf[hdr + 2];
                return (i + *cred_len <= len);
            }
            hdr = i - 4;
            if (hdr >= 0 && buf[hdr] == 0x04 && buf[hdr + 1] == 0x82) {
                *cred = buf + i;
                *cred_len = (buf[hdr + 2] << 8) | buf[hdr + 3];
                return (i + *cred_len <= len);
            }
        }
    }
    return FALSE;
}

static DWORD WINAPI ldap_sasl_server_thread(void *arg)
{
    LdapSaslSrv *cfg = (LdapSaslSrv *)arg;
    SOCKET c = accept(cfg->ls, NULL, NULL);
    if (c == INVALID_SOCKET) return 1;
    DWORD tv = 3000;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof tv);

    CredHandle sc;
    CtxtHandle sctx;
    BOOL has_ctx = FALSE;
    TimeStamp ts;
    if (AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &sc, &ts) != SEC_E_OK) {
        closesocket(c);
        return 1;
    }

    BYTE rx[8192], tx[8192];
    for (int step = 0; step < 2; step++) {
        int n = read_ber_msg(c, rx, sizeof rx);
        if (n <= 0) break;
        int msgid = 0, clen = 0;
        const BYTE *cred = NULL;
        if (!extract_sasl_cred_from_bind(rx, n, &msgid, &cred, &clen)) break;
        SecBuffer ib = { (ULONG)clen, SECBUFFER_TOKEN, (void *)cred };
        SecBufferDesc id = { SECBUFFER_VERSION, 1, &ib };
        BYTE out_tok[4096];
        SecBuffer ob = { sizeof out_tok, SECBUFFER_TOKEN, out_tok };
        SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
        ULONG sa = 0;
        SECURITY_STATUS st = AcceptSecurityContext(&sc, has_ctx ? &sctx : NULL, &id,
                                                   ASC_REQ_INTEGRITY | ASC_REQ_CONFIDENTIALITY,
                                                   SECURITY_NATIVE_DREP, &sctx, &od, &sa, &ts);
        if (st < 0) break;
        has_ctx = TRUE;
        if (st == SEC_I_CONTINUE_NEEDED) {
            int wn = build_ldap_bind_resp(tx, msgid, 14 /* LDAP_SASL_BIND_IN_PROGRESS */, out_tok, (int)ob.cbBuffer);
            send_all(c, tx, wn);
        } else if (st == SEC_E_OK) {
            int wn = build_ldap_bind_resp(tx, msgid, 0 /* LDAP_SUCCESS */, NULL, 0);
            send_all(c, tx, wn);
            cfg->bind_ok = TRUE;
        }
    }

    if (cfg->bind_ok) {
        /* Next bytes MUST be RFC 4422 SASL frames: [4-byte BE len][16-byte NTLM sig][protected BER Abandon/SearchRequest] */
        for (int f = 0; f < 3 && !cfg->saw_wrapped_search; f++) {
            BYTE hdr[4];
            if (recv_exact(c, hdr, 4) != 4) break;
            uint32_t flen = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) | ((uint32_t)hdr[2] << 8) | hdr[3];
            /* Cleartext BER starts with 0x30 ..., which would decode as flen >= 0x30000000 */
            if (flen <= 16 || flen >= 4096 || recv_exact(c, rx, (int)flen) != (int)flen) break;
            SecBuffer ub[2] = { { 16, SECBUFFER_TOKEN, rx }, { flen - 16, SECBUFFER_DATA, rx + 16 } };
            SecBufferDesc ud = { SECBUFFER_VERSION, 2, ub };
            ULONG qop = 0;
            SECURITY_STATUS ust = cfg->expect_encrypt
                ? DecryptMessage(&sctx, &ud, 0, &qop)
                : VerifySignature(&sctx, &ud, 0, &qop);
            if (ust != SEC_E_OK || ub[1].cbBuffer < 5 || rx[16] != 0x30) break;
            int p = 18;
            if (rx[17] & 0x80) p += (rx[17] & 0x7F);
            int smsgid = rx[p + 2];
            int op_off = p + 2 + rx[p + 1];
            BYTE op_tag = (op_off < (int)flen) ? rx[op_off] : 0;
            if (op_tag == 0x50 /* AbandonRequest */) {
                cfg->saw_wrapped_abandon = TRUE;
                continue;
            }
            if (op_tag == 0x63 /* SearchRequest */) {
                cfg->saw_wrapped_search = TRUE;
                BYTE resp[64], sig[16];
                int rlen = build_ldap_search_done(resp, smsgid);
                SecBuffer wb[2] = { { 16, SECBUFFER_TOKEN, sig }, { (ULONG)rlen, SECBUFFER_DATA, resp } };
                SecBufferDesc wd = { SECBUFFER_VERSION, 2, wb };
                SECURITY_STATUS wst = cfg->expect_encrypt
                    ? EncryptMessage(&sctx, 0, &wd, 0)
                    : MakeSignature(&sctx, 0, &wd, 0);
                if (wst == SEC_E_OK) {
                    uint32_t wlen = wb[0].cbBuffer + wb[1].cbBuffer;
                    BYTE frame[128];
                    frame[0] = (BYTE)(wlen >> 24); frame[1] = (BYTE)(wlen >> 16);
                    frame[2] = (BYTE)(wlen >> 8);  frame[3] = (BYTE)wlen;
                    memcpy(frame + 4, sig, wb[0].cbBuffer);
                    memcpy(frame + 4 + wb[0].cbBuffer, resp, wb[1].cbBuffer);
                    send_all(c, frame, (int)(4 + wlen));
                }
            }
        }
    }

    if (has_ctx) DeleteSecurityContext(&sctx);
    FreeCredentialsHandle(&sc);
    closesocket(c);
    return 0;
}

static void test_nh49_wldap32_sasl_and_w1924c(void)
{
    HMODULE ldap = LoadLibraryA("wldap32.dll");
    CHECK(ldap != NULL, "NH-49 LoadLibraryA(wldap32)");
    if (!ldap) return;

    typedef void *(__cdecl *init_t)(const char *, ULONG);
    typedef ULONG (__cdecl *setopt_t)(void *, int, const void *);
    typedef ULONG (__cdecl *bind_s_t)(void *, const char *, const void *, ULONG);
    typedef ULONG (__cdecl *search_s_t)(void *, const char *, ULONG, const char *, char **, ULONG, void **);
    typedef ULONG (__cdecl *msgfree_t)(void *);
    typedef ULONG (__cdecl *unbind_t)(void *);
    typedef BOOLEAN (__cdecl *stop_tls_t)(void *);

    init_t pInit = (init_t)(void *)GetProcAddress(ldap, "ldap_initA");
    init_t pSslInit = (init_t)(void *)GetProcAddress(ldap, "ldap_sslinitA");
    setopt_t pSetOpt = (setopt_t)(void *)GetProcAddress(ldap, "ldap_set_optionA");
    bind_s_t pBindS = (bind_s_t)(void *)GetProcAddress(ldap, "ldap_bind_sA");
    search_s_t pSearchS = (search_s_t)(void *)GetProcAddress(ldap, "ldap_search_sA");
    msgfree_t pMsgFree = (msgfree_t)(void *)GetProcAddress(ldap, "ldap_msgfree");
    unbind_t pUnbind = (unbind_t)(void *)GetProcAddress(ldap, "ldap_unbind");
    stop_tls_t pStopTls = (stop_tls_t)(void *)GetProcAddress(ldap, "ldap_stop_tls_s");
    typedef ULONG (__cdecl *abandon_t)(void *, ULONG);
    abandon_t pAbandon = (abandon_t)(void *)GetProcAddress(ldap, "ldap_abandon");
    CHECK(pInit && pSslInit && pSetOpt && pBindS && pSearchS && pMsgFree && pUnbind && pStopTls && pAbandon, "NH-49 wldap32 exports");
    if (!pInit || !pSetOpt || !pBindS || !pSearchS || !pUnbind) return;

    /* Run twice: mode 0 = LDAP_OPT_ENCRYPT + EX2 (0x201); mode 1 = LDAP_OPT_SIGN + EX1 (0x200) */
    for (int mode = 0; mode < 2; mode++) {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int salen = sizeof sa;
        CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0 &&
              getsockname(ls, (struct sockaddr *)&sa, &salen) == 0, "NH-49 listen mode=%d", mode);

        LdapSaslSrv srv;
        memset(&srv, 0, sizeof srv);
        srv.ls = ls;
        srv.expect_encrypt = (mode == 0);
        HANDLE th = CreateThread(NULL, 0, ldap_sasl_server_thread, &srv, 0, NULL);

        void *ld = pInit("127.0.0.1", ntohs(sa.sin_port));
        CHECK(ld != NULL, "NH-49 ldap_initA mode=%d", mode);
        if (ld) {
            ULONG v3 = 3, on = 1;
            pSetOpt(ld, 0x11 /* LDAP_OPT_PROTOCOL_VERSION */, &v3);
            if (mode == 0) pSetOpt(ld, 0x96 /* LDAP_OPT_ENCRYPT */, &on);
            else pSetOpt(ld, 0x95 /* LDAP_OPT_SIGN */, &on);

            ULONG brc = 0;
            if (mode == 0) {
                BYTE ex2[512];
                build_ex2(ex2, sizeof ex2, L"ldapu", L"LDAPDOM", L"LdapPass!", 2);
                brc = pBindS(ld, NULL, ex2, 0x0486 /* LDAP_AUTH_NTLM */);
            } else {
                T_AUTH_ID_EX1 ex1;
                memset(&ex1, 0, sizeof ex1);
                ex1.Version = 0x200u;
                ex1.Length = sizeof ex1;
                ex1.User = (WCHAR *)L"ldapu1"; ex1.UserLength = 6;
                ex1.Domain = (WCHAR *)L"LDAPDOM"; ex1.DomainLength = 7;
                ex1.Password = (WCHAR *)L"LdapPass1!"; ex1.PasswordLength = 10;
                ex1.Flags = 2; /* UNICODE */
                brc = pBindS(ld, NULL, &ex1, 0x0486 /* LDAP_AUTH_NTLM */);
            }
            CHECK(brc == 0, "NH-49 sspi_bind mode=%d rc=%lu", mode, (unsigned long)brc);

            if (pAbandon) pAbandon(ld, 99);
            void *res = NULL;
            ULONG src = pSearchS(ld, "dc=test", 0, "(objectClass=*)", NULL, 0, &res);
            CHECK(src == 0, "NH-49 wrapped ldap_search_s mode=%d rc=%lu", mode, (unsigned long)src);
            if (res) pMsgFree(res);
            pUnbind(ld);
        }
        WaitForSingleObject(th, 4000);
        CloseHandle(th);
        closesocket(ls);
        CHECK(srv.bind_ok && srv.saw_wrapped_abandon && srv.saw_wrapped_search,
              "NH-49 server saw SASL-wrapped Abandon + Search mode=%d bind_ok=%d ab=%d sr=%d",
              mode, srv.bind_ok, srv.saw_wrapped_abandon, srv.saw_wrapped_search);
    }

    /* Verify DECISIONS.md W19-24c: LDAPS refuses cleartext fallback after ldap_stop_tls_s */
    {
        KeyPair *kp = shared_key(0);
        PCCERT_CONTEXT cert = kp ? make_self_ca(kp, "CN=127.0.0.1") : NULL;
        SCHANNEL_CRED sc;
        memset(&sc, 0, sizeof sc);
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.cCreds = 1; sc.paCred = &cert;
        sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
        CredHandle sh;
        TimeStamp ts;
        if (AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &sh, &ts) == SEC_E_OK) {
            SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            int salen = sizeof sa;
            if (bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0 &&
                getsockname(ls, (struct sockaddr *)&sa, &salen) == 0) {
                TlsLoopSrv cfg = { ls, sh, FALSE, FALSE, 0, 1, FALSE, NULL };
                HANDLE th = CreateThread(NULL, 0, tls_loop_server_thread, &cfg, 0, NULL);
                void *ld = pSslInit("127.0.0.1", ntohs(sa.sin_port));
                if (ld) {
                    ULONG v3 = 3;
                    pSetOpt(ld, 0x11, &v3);
                    pSetOpt(ld, 0x81 /* LDAP_OPT_SERVER_CERTIFICATE */, (const void *)ldap_verify_cb);
                    ULONG (CDECL *pConnect)(void *, void *) = (ULONG (CDECL *)(void *, void *))(void *)GetProcAddress(ldap, "ldap_connect");
                    if (pConnect && pConnect(ld, NULL) == 0) {
                        pStopTls(ld);
                        /* W19-24c: after ldap_stop_tls_s on LDAPS, subsequent reconnect/bind MUST fail (no cleartext fallback) */
                        ULONG r = pBindS(ld, NULL, NULL, 0x80 /* LDAP_AUTH_SIMPLE */);
                        CHECK(r != 0, "NH-49 W19-24c LDAPS refused cleartext fallback after stop_tls rc=%lu", (unsigned long)r);
                    }
                    pUnbind(ld);
                }
                WaitForSingleObject(th, 4000);
                CloseHandle(th);
            }
            closesocket(ls);
            FreeCredentialsHandle(&sh);
        }
        if (cert) CertFreeCertificateContext(cert);
    }
}

/* ================================================================== NH-48 + NH-50 (3-tier chain + cross-process HTTP.sys + SD) */
static int run_child_http_server(unsigned port, const BYTE *expected_cli_der, DWORD expected_cli_len, const char *ready_ev_name)
{
    HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
    if (HttpInitialize(v2, HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL) != NO_ERROR) return 10;

    /* 1. Verify Process B sees Process A's HttpServiceConfigSSLCertInfo via QueryExact AND QueryNext */
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons((u_short)port);
    HTTP_SERVICE_CONFIG_SSL_QUERY q;
    memset(&q, 0, sizeof q);
    q.QueryDesc = HttpServiceConfigQueryExact;
    q.KeyDesc.pIpPort = (LPSOCKADDR)&sa;
    BYTE qbuf[2048];
    ULONG qret = 0;
    ULONG st = HttpQueryServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &q, sizeof q, qbuf, sizeof qbuf, &qret, NULL);
    if (st != NO_ERROR) { printf("CHILD FAIL QueryExact st=%lu\n", (unsigned long)st); return 11; }
    HTTP_SERVICE_CONFIG_SSL_SET *got = (HTTP_SERVICE_CONFIG_SSL_SET *)qbuf;
    if (!(got->ParamDesc.DefaultFlags & HTTP_SERVICE_CONFIG_SSL_FLAG_NEGOTIATE_CLIENT_CERT)) {
        printf("CHILD FAIL DefaultFlags=0x%lx\n", (unsigned long)got->ParamDesc.DefaultFlags);
        return 12;
    }

    /* Also verify QueryNext finds our binding */
    BOOL found_next = FALSE;
    for (DWORD tok = 0; tok < 64; tok++) {
        HTTP_SERVICE_CONFIG_SSL_QUERY qn;
        memset(&qn, 0, sizeof qn);
        qn.QueryDesc = HttpServiceConfigQueryNext;
        qn.dwToken = tok;
        ULONG nret = 0;
        ULONG nst = HttpQueryServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &qn, sizeof qn, qbuf, sizeof qbuf, &nret, NULL);
        if (nst == ERROR_NO_MORE_ITEMS) break;
        if (nst == NO_ERROR) {
            HTTP_SERVICE_CONFIG_SSL_SET *it = (HTTP_SERVICE_CONFIG_SSL_SET *)qbuf;
            if (it->KeyDesc.pIpPort && ((struct sockaddr_in *)it->KeyDesc.pIpPort)->sin_port == htons((u_short)port)) {
                found_next = TRUE;
                break;
            }
        }
    }
    if (!found_next) { printf("CHILD FAIL QueryNext did not find port %u\n", port); return 13; }

    /* 2. Serve HTTPS on port WITHOUT calling HttpSetServiceConfiguration in Process B! */
    HTTP_SERVER_SESSION_ID sid = 0;
    HTTP_URL_GROUP_ID gid = 0;
    HANDLE hq = NULL;
    if (HttpCreateServerSession(v2, &sid, 0) != NO_ERROR ||
        HttpCreateUrlGroup(sid, &gid, 0) != NO_ERROR ||
        HttpCreateRequestQueue(v2, NULL, NULL, 0, &hq) != NO_ERROR) return 14;
    HTTP_BINDING_INFO bi = { { 1 }, hq };
    WCHAR url[128];
    swprintf(url, 128, L"https://127.0.0.1:%u/nh50/", port);
    if (HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof bi) != NO_ERROR ||
        HttpAddUrlToUrlGroup(gid, url, 0, 0) != NO_ERROR) return 15;

    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }

    BYTE rbuf[8192];
    ULONG got_b = 0;
    ULONG rc = HttpReceiveHttpRequest(hq, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &got_b, NULL);
    if (rc != NO_ERROR) { printf("CHILD FAIL HttpReceiveHttpRequest rc=%lu\n", (unsigned long)rc); return 16; }
    PHTTP_REQUEST req = (PHTTP_REQUEST)rbuf;

    /* Verify HttpReceiveClientCertificate short-buffer -> ERROR_MORE_DATA then full read */
    ULONG need = 0;
    ULONG cc_rc1 = HttpReceiveClientCertificate(hq, req->ConnectionId, 0, NULL, 0, &need, NULL);
    if (cc_rc1 != ERROR_MORE_DATA || need < sizeof(T_HTTP_SSL_CLIENT_CERT_INFO) + expected_cli_len) {
        printf("CHILD FAIL HttpReceiveClientCertificate probe rc=%lu need=%lu\n", (unsigned long)cc_rc1, (unsigned long)need);
        return 17;
    }
    BYTE cbuf[8192];
    ULONG cgot = 0;
    ULONG cc_rc2 = HttpReceiveClientCertificate(hq, req->ConnectionId, 0, (PHTTP_SSL_CLIENT_CERT_INFO)cbuf, sizeof cbuf, &cgot, NULL);
    if (cc_rc2 != NO_ERROR) { printf("CHILD FAIL HttpReceiveClientCertificate rc=%lu\n", (unsigned long)cc_rc2); return 18; }
    T_HTTP_SSL_CLIENT_CERT_INFO *ci = (T_HTTP_SSL_CLIENT_CERT_INFO *)cbuf;
    if (ci->CertEncodedSize != expected_cli_len || !ci->pCertEncoded ||
        memcmp(ci->pCertEncoded, expected_cli_der, expected_cli_len) != 0) {
        printf("CHILD FAIL client cert DER mismatch got=%lu exp=%lu\n", (unsigned long)ci->CertEncodedSize, (unsigned long)expected_cli_len);
        return 19;
    }

    HTTP_RESPONSE resp;
    memset(&resp, 0, sizeof resp);
    resp.StatusCode = 200;
    resp.pReason = "OK"; resp.ReasonLength = 2;
    HTTP_DATA_CHUNK chunk;
    memset(&chunk, 0, sizeof chunk);
    chunk.DataChunkType = HttpDataChunkFromMemory;
    chunk.FromMemory.pBuffer = (void *)"NH50-MTLS-OK";
    chunk.FromMemory.BufferLength = 12;
    resp.EntityChunkCount = 1;
    resp.pEntityChunks = &chunk;
    ULONG sent = 0;
    HttpSendHttpResponse(hq, req->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL);

    HttpCloseRequestQueue(hq);
    HttpCloseUrlGroup(gid);
    HttpCloseServerSession(sid);
    /* Delete binding from Process B so Process A verifies its local cache does not serve stale data */
    HTTP_SERVICE_CONFIG_SSL_SET del_set;
    memset(&del_set, 0, sizeof del_set);
    del_set.KeyDesc.pIpPort = (LPSOCKADDR)&sa;
    if (HttpDeleteServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &del_set, sizeof del_set, NULL) != NO_ERROR) {
        printf("CHILD FAIL remote HttpDeleteServiceConfiguration\n");
        return 20;
    }
    HttpTerminate(HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
    return 0;
}

static void test_nh48_nh50_chains_and_httpapi(void)
{
    /* Build 3-tier CA: Root -> Inter -> LeafSrv & LeafCli */
    KeyPair *kpRoot = shared_key(0), *kpInter = shared_key(1), *kpSrv = shared_key(0), *kpCli = shared_key(0);
    CHECK(kpRoot && kpInter && kpSrv && kpCli, "NH-48 3-tier keys");
    if (!kpRoot || !kpInter || !kpSrv || !kpCli) return;
    PCCERT_CONTEXT cRoot = make_self_ca(kpRoot, "CN=NH48 Root CA");
    PCCERT_CONTEXT cInter = cRoot ? sign_cert(kpRoot, cRoot, kpInter, "CN=NH48 Inter CA", TRUE, NULL, FALSE, 0x21) : NULL;
    PCCERT_CONTEXT cSrv = cInter ? sign_cert(kpInter, cInter, kpSrv, "CN=127.0.0.1", FALSE, L"nh48.local", TRUE, 0x22) : NULL;
    PCCERT_CONTEXT cCli = cInter ? sign_cert(kpInter, cInter, kpCli, "CN=nh48-client", FALSE, NULL, FALSE, 0x23) : NULL;
    CHECK(cRoot && cInter && cSrv && cCli, "NH-48 3-tier certs");
    if (!cRoot || !cInter || !cSrv || !cCli) return;

    /* Put LeafSrv + Inter ONLY in memory store stSrv; LeafCli + Inter ONLY in memory store stCli */
    HCERTSTORE stRoot = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    HCERTSTORE stSrv = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    HCERTSTORE stCli = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    PCCERT_CONTEXT srvInStore = NULL, cliInStore = NULL;
    CHECK(stRoot && stSrv && stCli &&
          CertAddCertificateContextToStore(stRoot, cRoot, CERT_STORE_ADD_ALWAYS, NULL) &&
          CertAddCertificateContextToStore(stSrv, cInter, CERT_STORE_ADD_ALWAYS, NULL) &&
          CertAddCertificateContextToStore(stSrv, cSrv, CERT_STORE_ADD_ALWAYS, &srvInStore) &&
          CertAddCertificateContextToStore(stCli, cInter, CERT_STORE_ADD_ALWAYS, NULL) &&
          CertAddCertificateContextToStore(stCli, cCli, CERT_STORE_ADD_ALWAYS, &cliInStore),
          "NH-48 memory stores");

    /* --- 1. Schannel 3-tier outbound + inbound (server & client both send InterCA) --- */
    {
        SCHANNEL_CRED sc, cc;
        memset(&sc, 0, sizeof sc);
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.cCreds = 1; sc.paCred = &srvInStore; sc.hRootStore = stRoot;
        sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
        memset(&cc, 0, sizeof cc);
        cc.dwVersion = SCHANNEL_CRED_VERSION;
        cc.cCreds = 1; cc.paCred = &cliInStore; cc.hRootStore = stRoot;
        cc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;

        CredHandle sh, ch;
        TimeStamp ts;
        CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &sh, &ts) == SEC_E_OK &&
              AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc, NULL, NULL, &ch, &ts) == SEC_E_OK,
              "NH-48 Schannel 3-tier creds");
        CtxtHandle cctx, sctx;
        SECURITY_STATUS st = schannel_handshake(&ch, &sh, L"nh48.local",
                                                ISC_REQ_STREAM | ISC_REQ_USE_SUPPLIED_CREDS,
                                                ASC_REQ_STREAM | ASC_REQ_MUTUAL_AUTH, &cctx, &sctx, NULL);
        CHECK(st == SEC_E_OK, "NH-48 Schannel 3-tier handshake WITHOUT MANUAL_CRED_VALIDATION st=0x%lx", (unsigned long)st);
        if (st == SEC_E_OK) {
            PCCERT_CONTEXT rSrv = NULL, rCli = NULL;
            CHECK(QueryContextAttributesW(&cctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &rSrv) == SEC_E_OK && rSrv &&
                  count_store_certs(rSrv->hCertStore) >= 2,
                  "NH-48 Schannel client REMOTE_CERT_CONTEXT carries InterCA (cnt=%d)", rSrv ? count_store_certs(rSrv->hCertStore) : -1);
            CHECK(QueryContextAttributesW(&sctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &rCli) == SEC_E_OK && rCli &&
                  count_store_certs(rCli->hCertStore) >= 2,
                  "NH-48 Schannel server REMOTE_CERT_CONTEXT carries client InterCA (cnt=%d)", rCli ? count_store_certs(rCli->hCertStore) : -1);
            if (rSrv) CertFreeCertificateContext(rSrv);
            if (rCli) CertFreeCertificateContext(rCli);
            DeleteSecurityContext(&cctx);
            DeleteSecurityContext(&sctx);
        }
        FreeCredentialsHandle(&ch);
        FreeCredentialsHandle(&sh);
    }

    /* Temporarily install ONLY RootCA in CU\Root (NOT InterCA!) for WinHTTP, WWSAPI, WLDAP32, HTTP.sys */
    HCERTSTORE sysRoot = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"Root");
    HCERTSTORE sysMy = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"MY");
    PCCERT_CONTEXT addedRoot = NULL, addedMyInter = NULL, addedMySrv = NULL;
    CHECK(sysRoot && sysMy &&
          CertAddCertificateContextToStore(sysRoot, cRoot, CERT_STORE_ADD_ALWAYS, &addedRoot) &&
          CertAddCertificateContextToStore(sysMy, cInter, CERT_STORE_ADD_ALWAYS, &addedMyInter) &&
          CertAddCertificateContextToStore(sysMy, cSrv, CERT_STORE_ADD_ALWAYS, &addedMySrv),
          "NH-48 temp CU Root + MY setup");

    /* --- 2. WLDAP32 VERIFYSERVERCERT + LDAP_OPT_CLIENT_CERTIFICATE + WWSAPI certValCb & custom client cert (NH-48 + NH-49) --- */
    {
        SCHANNEL_CRED sc;
        memset(&sc, 0, sizeof sc);
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.cCreds = 1; sc.paCred = &srvInStore; sc.hRootStore = stRoot;
        sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
        CredHandle sh;
        TimeStamp ts;
        if (AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &sh, &ts) == SEC_E_OK) {
            SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            int salen = sizeof sa;
            if (bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0 &&
                getsockname(ls, (struct sockaddr *)&sa, &salen) == 0) {
                HANDLE conn_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
                TlsLoopSrv cfg = { ls, sh, TRUE, FALSE, 0, 2, TRUE, conn_ev };
                HANDLE th = CreateThread(NULL, 0, tls_loop_server_thread, &cfg, 0, NULL);

                /* 2a. WLDAP32 LDAPS mTLS with VERIFYSERVERCERT + LDAP_OPT_CLIENT_CERTIFICATE */
                HMODULE ldap = LoadLibraryA("wldap32.dll");
                if (ldap) {
                    typedef void *(__cdecl *sslinit_t)(const char *, ULONG);
                    typedef ULONG (__cdecl *setopt_t)(void *, int, const void *);
                    typedef ULONG (__cdecl *conn_t)(void *, void *);
                    typedef ULONG (__cdecl *unbind_t)(void *);
                    sslinit_t pSslInit = (sslinit_t)(void *)GetProcAddress(ldap, "ldap_sslinitA");
                    setopt_t pSetOpt = (setopt_t)(void *)GetProcAddress(ldap, "ldap_set_optionA");
                    conn_t pConn = (conn_t)(void *)GetProcAddress(ldap, "ldap_connect");
                    unbind_t pUnbind = (unbind_t)(void *)GetProcAddress(ldap, "ldap_unbind");
                    if (pSslInit && pSetOpt && pConn && pUnbind) {
                        g_ldap_verify_called = 0; g_ldap_verify_store_certs = 0;
                        g_ldap_cli_cert_called = 0; g_ldap_cli_cert_src = cliInStore;
                        void *ld = pSslInit("127.0.0.1", ntohs(sa.sin_port));
                        if (ld) {
                            ULONG v3 = 3;
                            pSetOpt(ld, 0x11, &v3);
                            pSetOpt(ld, 0x81 /* LDAP_OPT_SERVER_CERTIFICATE */, (const void *)ldap_verify_cb);
                            pSetOpt(ld, 0x80 /* LDAP_OPT_CLIENT_CERTIFICATE */, (const void *)ldap_client_cert_cb);
                            ULONG crc = pConn(ld, NULL);
                            CHECK(crc == 0, "NH-48/49 WLDAP32 LDAPS mTLS connect rc=%lu", (unsigned long)crc);
                            CHECK(g_ldap_verify_called == 1 && g_ldap_verify_store_certs >= 2,
                                  "NH-48 WLDAP32 VERIFYSERVERCERT received InterCA (called=%d cnt=%d)",
                                  g_ldap_verify_called, g_ldap_verify_store_certs);
                            CHECK(g_ldap_cli_cert_called == 1, "NH-49 WLDAP32 LDAP_OPT_CLIENT_CERTIFICATE invoked (%d)", g_ldap_cli_cert_called);
                            pUnbind(ld);
                        }
                    }
                }
                WaitForSingleObject(conn_ev, 3000);
                CHECK(cfg.got_client_cert && cfg.client_cert_store_count >= 2,
                      "NH-48/49 server received WLDAP32 mTLS client cert + InterCA (got=%d cnt=%d)",
                      cfg.got_client_cert, cfg.client_cert_store_count);
                cfg.got_client_cert = FALSE; cfg.client_cert_store_count = 0;

                /* 2b. WWSAPI certValCb + custom client cert (outbound & inbound 3-tier chains) */
                HMODULE ws = LoadLibraryA("webservices.dll");
                if (ws) {
                    typedef struct { ULONG id; void *value; ULONG valueSize; } WS_PROP;
                    typedef struct { ULONG type; WS_PROP *props; ULONG propCount; } WS_SB;
                    typedef struct { WS_SB binding; void *localCert; } WS_SSL_SB;
                    typedef struct { WS_SB **bindings; ULONG count; WS_PROP *props; ULONG propCount; } WS_SD;
                    typedef struct { ULONG len; WCHAR *chars; } WS_STR;
                    typedef struct { WS_STR url; void *h; void *e; void *i; } WS_EP;
                    typedef struct { HRESULT (CALLBACK *cb)(PCCERT_CONTEXT, void *); void *state; } WS_CVC;
                    typedef struct { ULONG type; HRESULT (CALLBACK *cb)(void *, const void *, const void *, const void **, void *); void *state; } WS_CUSTOM_CC;
                    typedef HRESULT (WINAPI *cc_t)(ULONG, ULONG, void *, ULONG, void *, void **, void *);
                    typedef HRESULT (WINAPI *oc_t)(void *, void *, void *, void *);
                    typedef HRESULT (WINAPI *cl_t)(void *, void *, void *);
                    typedef void (WINAPI *fc_t)(void *);
                    typedef HRESULT (WINAPI *cm_t)(void *, void *, ULONG, void **, void *);
                    typedef HRESULT (WINAPI *sr_t)(void *, void *, void *, void *);
                    cc_t pCC = (cc_t)(void *)GetProcAddress(ws, "WsCreateChannel");
                    oc_t pOC = (oc_t)(void *)GetProcAddress(ws, "WsOpenChannel");
                    cl_t pCL = (cl_t)(void *)GetProcAddress(ws, "WsCloseChannel");
                    fc_t pFC = (fc_t)(void *)GetProcAddress(ws, "WsFreeChannel");
                    cm_t pCM = (cm_t)(void *)GetProcAddress(ws, "WsCreateMessageForChannel");
                    sr_t pSend = (sr_t)(void *)GetProcAddress(ws, "WsWriteMessageStart");
                    sr_t pEnd = (sr_t)(void *)GetProcAddress(ws, "WsWriteMessageEnd");
                    if (pCC && pOC && pCL && pFC) {
                        g_ws_verify_called = 0; g_ws_verify_store_certs = 0;
                        g_ws_get_cert_called = 0; g_ws_cli_cert_src = cliInStore;
                        ULONG no_rev = 1;
                        WS_CVC cvc = { ws_cert_val_cb, NULL };
                        WS_PROP sprops[2] = {
                            { 21 /* DISABLE_CERT_REVOCATION_CHECK */, &no_rev, sizeof no_rev },
                            { 23 /* CERTIFICATE_VALIDATION_CALLBACK_CONTEXT */, &cvc, sizeof cvc }
                        };
                        WS_CUSTOM_CC ccc = { 3 /* CUSTOM */, ws_get_cert_cb, NULL };
                        WS_SSL_SB sslb = { { 1 /* SSL_TRANSPORT */, sprops, 2 }, &ccc };
                        WS_SB *bs[1] = { &sslb.binding };
                        WS_SD sd = { bs, 1, NULL, 0 };
                        void *ch = NULL;
                        HRESULT hr = pCC(0x08 /* WS_CHANNEL_TYPE_REQUEST */, 0 /* WS_HTTP_CHANNEL_BINDING */, NULL, 0, &sd, &ch, NULL);
                        CHECK(SUCCEEDED(hr) && ch != NULL, "NH-48 WWSAPI WsCreateChannel hr=0x%lx", (unsigned long)hr);
                        WCHAR wurl[128];
                        swprintf(wurl, 128, L"https://127.0.0.1:%u/nh48", (unsigned)ntohs(sa.sin_port));
                        WS_EP ep = { { (ULONG)wcslen(wurl), wurl }, NULL, NULL, NULL };
                        if (SUCCEEDED(hr) && ch) {
                            hr = pOC(ch, &ep, NULL, NULL);
                            CHECK(SUCCEEDED(hr), "NH-48 WWSAPI WsOpenChannel hr=0x%lx", (unsigned long)hr);
                            /* HTTP channel connects & runs TLS handshake + certValCb on message send */
                            void *msg = NULL;
                            if (SUCCEEDED(hr) && pCM && pSend && pEnd) {
                                hr = pCM(ch, NULL, 0, &msg, NULL);
                                CHECK(SUCCEEDED(hr) && msg != NULL, "NH-48 WWSAPI WsCreateMessageForChannel hr=0x%lx", (unsigned long)hr);
                            }
                            if (SUCCEEDED(hr) && msg) {
                                typedef HRESULT (WINAPI *im_t)(void *, ULONG, void *, void *);
                                typedef void (WINAPI *fm_t)(void *);
                                im_t pIM = (im_t)(void *)GetProcAddress(ws, "WsInitializeMessage");
                                fm_t pFM = (fm_t)(void *)GetProcAddress(ws, "WsFreeMessage");
                                if (pIM) hr = pIM(msg, 0 /* WS_BLANK_MESSAGE */, NULL, NULL);
                                CHECK(SUCCEEDED(hr), "NH-48 WWSAPI WsInitializeMessage hr=0x%lx", (unsigned long)hr);
                                if (SUCCEEDED(hr)) hr = pSend(ch, msg, NULL, NULL);
                                CHECK(SUCCEEDED(hr), "NH-48 WWSAPI WsWriteMessageStart hr=0x%lx", (unsigned long)hr);
                                if (SUCCEEDED(hr)) hr = pEnd(ch, msg, NULL, NULL);
                                CHECK(SUCCEEDED(hr), "NH-48 WWSAPI WsWriteMessageEnd hr=0x%lx", (unsigned long)hr);
                                if (pFM) pFM(msg);
                            }
                            pCL(ch, NULL, NULL);
                            pFC(ch);
                        }
                        WaitForSingleObject(conn_ev, 3000);
                        CHECK(g_ws_verify_called >= 1 && g_ws_verify_store_certs >= 2,
                              "NH-48 WWSAPI certValCb received InterCA (called=%d cnt=%d)",
                              g_ws_verify_called, g_ws_verify_store_certs);
                        CHECK(g_ws_get_cert_called >= 1 && cfg.got_client_cert && cfg.client_cert_store_count >= 2,
                              "NH-48 WWSAPI outbound client cert + InterCA (cb=%d got=%d cnt=%d)",
                              g_ws_get_cert_called, cfg.got_client_cert, cfg.client_cert_store_count);
                    }
                }
                WaitForSingleObject(th, 4000);
                CloseHandle(th);
                CloseHandle(conn_ev);
            }
            closesocket(ls);
            FreeCredentialsHandle(&sh);
        }
    }

    /* --- 3. NH-50 + NH-48: Two-process HTTP.sys SSLCertInfo + NEGOTIATE_CLIENT_CERT + WinHTTP opt 78 --- */
    {
        HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
        CHECK(HttpInitialize(v2, HTTP_INITIALIZE_CONFIG, NULL) == NO_ERROR, "NH-50 HttpInitialize");

        /* Pick a free loopback port */
        SOCKET probe_s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int salen = sizeof sa;
        CHECK(bind(probe_s, (struct sockaddr *)&sa, sizeof sa) == 0 && getsockname(probe_s, (struct sockaddr *)&sa, &salen) == 0,
              "NH-50 ephemeral port");
        unsigned port = ntohs(sa.sin_port);
        closesocket(probe_s);

        BYTE sha1[20];
        DWORD sha1_len = sizeof sha1;
        CHECK(CertGetCertificateContextProperty(cSrv, CERT_SHA1_HASH_PROP_ID, sha1, &sha1_len) && sha1_len == 20, "NH-50 srv SHA1");

        HTTP_SERVICE_CONFIG_SSL_SET ssl_set;
        memset(&ssl_set, 0, sizeof ssl_set);
        ssl_set.KeyDesc.pIpPort = (LPSOCKADDR)&sa;
        ssl_set.ParamDesc.SslHashLength = sha1_len;
        ssl_set.ParamDesc.pSslHash = sha1;
        ssl_set.ParamDesc.pSslCertStoreName = (PWSTR)L"MY";
        ssl_set.ParamDesc.DefaultFlags = HTTP_SERVICE_CONFIG_SSL_FLAG_NEGOTIATE_CLIENT_CERT;
        HttpDeleteServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_set, sizeof ssl_set, NULL);
        ULONG s_rc = HttpSetServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_set, sizeof ssl_set, NULL);
        CHECK(s_rc == NO_ERROR, "NH-50 Process A HttpSetServiceConfiguration rc=%lu", (unsigned long)s_rc);

        /* Write client cert DER to temp file for Process B to verify exact match */
        char tmpdir[MAX_PATH], derpath[MAX_PATH], exepath[MAX_PATH], cmd[1024], evname[64];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(derpath, sizeof derpath, "%snh50_cli_%lu.der", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(derpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, cCli->pbCertEncoded, cCli->cbCertEncoded, &wr, NULL) && wr == cCli->cbCertEncoded,
              "NH-50 write cli DER");
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

        snprintf(evname, sizeof evname, "Local\\nh50_ready_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, evname);
        CHECK(build_peer_exe_path(FALSE, exepath, sizeof exepath), "NH-50 self exe path");
        snprintf(cmd, sizeof cmd, "\"%s\" --child-http %u \"%s\" %s", exepath, port, derpath, evname);
        STARTUPINFOA si; PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "NH-50 spawn Process B");
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(ev, 4000) == WAIT_OBJECT_0, "NH-50 Process B listener ready");

            /* WinHTTP client connects to Process B's 3-tier HTTPS server with 3-tier mTLS client cert */
            HINTERNET hSess = WinHttpOpen(L"NH50Test/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
            HINTERNET hConn = hSess ? WinHttpConnect(hSess, L"127.0.0.1", (INTERNET_PORT)port, 0) : NULL;
            HINTERNET hReq = hConn ? WinHttpOpenRequest(hConn, L"GET", L"/nh50/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE) : NULL;
            CHECK(hReq != NULL, "NH-50/48 WinHTTP open request");
            if (hReq) {
                CHECK(WinHttpSetOption(hReq, WINHTTP_OPTION_CLIENT_CERT_CONTEXT, (LPVOID)cliInStore, sizeof(CERT_CONTEXT)),
                      "NH-48 WinHTTP set mTLS client cert");
                BOOL sent_ok = WinHttpSendRequest(hReq, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(hReq, NULL);
                CHECK(sent_ok, "NH-50/48 WinHTTP 3-tier HTTPS + mTLS request gle=%lu", (unsigned long)GetLastError());
                if (sent_ok) {
                    /* Verify WinHTTP opt 78 (WINHTTP_OPTION_SERVER_CERT_CONTEXT) carries server's InterCA */
                    PCCERT_CONTEXT srvCert = NULL;
                    DWORD slen = sizeof srvCert;
                    CHECK(WinHttpQueryOption(hReq, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &srvCert, &slen) && srvCert != NULL,
                          "NH-48 WinHTTP opt 78 SERVER_CERT_CONTEXT");
                    if (srvCert) {
                        int ncerts = count_store_certs(srvCert->hCertStore);
                        CHECK(ncerts >= 2, "NH-48 WinHTTP opt 78 hCertStore contains InterCA (cnt=%d)", ncerts);
                        CERT_CHAIN_PARA cpara;
                        memset(&cpara, 0, sizeof cpara);
                        cpara.cbSize = sizeof cpara;
                        PCCERT_CHAIN_CONTEXT chain = NULL;
                        CHECK(CertGetCertificateChain(NULL, srvCert, NULL, srvCert->hCertStore, &cpara, 0, NULL, &chain) &&
                              chain && chain->cChain >= 1 && chain->rgpChain[0]->cElement >= 3 &&
                              chain->TrustStatus.dwErrorStatus == 0,
                              "NH-48 WinHTTP opt 78 CertGetCertificateChain 3-tier trusted (err=0x%lx el=%lu)",
                              chain ? (unsigned long)chain->TrustStatus.dwErrorStatus : 0xFFFFFFFFul,
                              (chain && chain->cChain) ? (unsigned long)chain->rgpChain[0]->cElement : 0ul);
                        if (chain) CertFreeCertificateChain(chain);
                        CertFreeCertificateContext(srvCert);
                    }
                    char body[64] = { 0 };
                    DWORD rd = 0;
                    CHECK(WinHttpReadData(hReq, body, sizeof body - 1, &rd) && rd == 12 && memcmp(body, "NH50-MTLS-OK", 12) == 0,
                          "NH-50 WinHTTP body='%s'", body);
                }
                WinHttpCloseHandle(hReq);
            }
            if (hConn) WinHttpCloseHandle(hConn);
            if (hSess) WinHttpCloseHandle(hSess);

            CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "NH-50 Process B exited");
            DWORD code = 99;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0, "NH-50 Process B exit code=%lu", (unsigned long)code);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        CloseHandle(ev);
        DeleteFileA(derpath);
        /* Process B deleted the binding from the registry; Process A's stale g_ssl_certs MUST NOT mask it */
        {
            HTTP_SERVICE_CONFIG_SSL_QUERY qstale;
            memset(&qstale, 0, sizeof qstale);
            qstale.QueryDesc = HttpServiceConfigQueryExact;
            qstale.KeyDesc.pIpPort = (LPSOCKADDR)&sa;
            BYTE qbuf[512];
            ULONG qret = 0;
            ULONG qrc = HttpQueryServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &qstale, sizeof qstale, qbuf, sizeof qbuf, &qret, NULL);
            CHECK(qrc == ERROR_FILE_NOT_FOUND, "NH-50 Process A QueryExact sees remote delete (rc=%lu)", (unsigned long)qrc);
            ULONG drc = HttpDeleteServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_set, sizeof ssl_set, NULL);
            CHECK(drc == ERROR_FILE_NOT_FOUND, "NH-50 Process A Delete sees remote delete (rc=%lu)", (unsigned long)drc);
        }
        HttpTerminate(HTTP_INITIALIZE_CONFIG, NULL);
    }

    /* --- 4. NH-50: HttpCreateRequestQueue SD + OPEN_EXISTING + GetSecurityInfo + DuplicateHandle --- */
    {
        HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
        CHECK(HttpInitialize(v2, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR, "NH-50 RQ init");
        PSECURITY_DESCRIPTOR sd_deny = NULL, sd_rw = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(D;;GA;;;WD)", SDDL_REVISION_1, &sd_deny, NULL) &&
              ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GRGW;;;WD)", SDDL_REVISION_1, &sd_rw, NULL),
              "NH-50 SDDL SDs");
        if (sd_deny && sd_rw) {
            SECURITY_ATTRIBUTES sa_d = { sizeof sa_d, sd_deny, FALSE };
            WCHAR qdeny[64], qrw[64];
            swprintf(qdeny, 64, L"NH50DenyQ_%lu", (unsigned long)GetCurrentProcessId());
            swprintf(qrw, 64, L"NH50RwQ_%lu", (unsigned long)GetCurrentProcessId());
            HANDLE hq1 = NULL, hq2 = NULL;
            CHECK(HttpCreateRequestQueue(v2, qdeny, &sa_d, 0, &hq1) == NO_ERROR && hq1 != NULL, "NH-50 create deny queue");
            if (hq1) {
                PACL dacl = NULL; PSECURITY_DESCRIPTOR out_sd = NULL;
                CHECK(GetSecurityInfo(hq1, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL, &out_sd) == ERROR_SUCCESS &&
                      dacl != NULL, "NH-50 GetSecurityInfo on request queue");
                if (out_sd) LocalFree(out_sd);
                ULONG orc = HttpCreateRequestQueue(v2, qdeny, NULL, HTTP_CREATE_REQUEST_QUEUE_FLAG_OPEN_EXISTING, &hq2);
                CHECK(orc == ERROR_ACCESS_DENIED, "NH-50 OPEN_EXISTING denied by DACL rc=%lu", (unsigned long)orc);
                if (hq2) HttpCloseRequestQueue(hq2);
                HttpCloseRequestQueue(hq1);
            }

            SECURITY_ATTRIBUTES sa_r = { sizeof sa_r, sd_rw, FALSE };
            HANDLE hr1 = NULL, hr2 = NULL, hdup_ok = NULL, hdup_bad = NULL;
            CHECK(HttpCreateRequestQueue(v2, qrw, &sa_r, 0, &hr1) == NO_ERROR && hr1 != NULL, "NH-50 create rw queue");
            if (hr1) {
                CHECK(HttpCreateRequestQueue(v2, qrw, NULL, HTTP_CREATE_REQUEST_QUEUE_FLAG_OPEN_EXISTING, &hr2) == NO_ERROR && hr2 != NULL,
                      "NH-50 OPEN_EXISTING allowed by GRGW DACL");
                if (hr2) {
                    CHECK(DuplicateHandle(GetCurrentProcess(), hr2, GetCurrentProcess(), &hdup_ok, 0, FALSE, DUPLICATE_SAME_ACCESS),
                          "NH-50 DuplicateHandle SAME_ACCESS");
                    if (hdup_ok) CloseHandle(hdup_ok);
                    SetLastError(0);
                    BOOL widen = DuplicateHandle(GetCurrentProcess(), hr2, GetCurrentProcess(), &hdup_bad, DELETE, FALSE, 0);
                    CHECK(!widen && GetLastError() == ERROR_ACCESS_DENIED,
                          "NH-50 DuplicateHandle widening to DELETE denied (widen=%d gle=%lu)", widen, (unsigned long)GetLastError());
                    if (hdup_bad) CloseHandle(hdup_bad);
                    HttpCloseRequestQueue(hr2);
                }
                HttpCloseRequestQueue(hr1);
            }
        }
        if (sd_deny) LocalFree(sd_deny);
        if (sd_rw) LocalFree(sd_rw);
        HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
    }

    /* Clean up temporary CU\Root and CU\MY entries */
    if (addedRoot) CertDeleteCertificateFromStore(addedRoot);
    if (addedMySrv) CertDeleteCertificateFromStore(addedMySrv);
    if (addedMyInter) CertDeleteCertificateFromStore(addedMyInter);
    if (sysRoot) CertCloseStore(sysRoot, 0);
    if (sysMy) CertCloseStore(sysMy, 0);
    if (srvInStore) CertFreeCertificateContext(srvInStore);
    if (cliInStore) CertFreeCertificateContext(cliInStore);
    CertCloseStore(stRoot, 0);
    CertCloseStore(stSrv, 0);
    CertCloseStore(stCli, 0);
    CertFreeCertificateContext(cCli);
    CertFreeCertificateContext(cSrv);
    CertFreeCertificateContext(cInter);
    CertFreeCertificateContext(cRoot);
}

/* ================================================================== NH-51 */
static int run_child_credui_ipc(const char *in_path, const char *out_path)
{
    HMODULE cr = LoadLibraryA("credui.dll");
    if (!cr) return 20;
    typedef BOOL (WINAPI *pack_t)(DWORD, WCHAR *, WCHAR *, BYTE *, DWORD *);
    typedef BOOL (WINAPI *unpack_t)(DWORD, void *, DWORD, WCHAR *, DWORD *, WCHAR *, DWORD *, WCHAR *, DWORD *);
    pack_t pPack = (pack_t)(void *)GetProcAddress(cr, "CredPackAuthenticationBufferW");
    unpack_t pUnpack = (unpack_t)(void *)GetProcAddress(cr, "CredUnPackAuthenticationBufferW");
    if (!pPack || !pUnpack) return 21;

    HANDLE hf = CreateFileA(in_path, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 22;
    BYTE buf[512];
    DWORD rd = 0;
    BOOL ok = ReadFile(hf, buf, sizeof buf, &rd, NULL);
    CloseHandle(hf);
    if (!ok || rd < 28) return 23;

    /* If we are 32-bit child: parent (64-bit) packed with CRED_PACK_WOW_BUFFER -> unpack with 0!
     * If we are 64-bit child: parent (32-bit) packed with 0 -> unpack with CRED_PACK_WOW_BUFFER! */
    DWORD flags = (sizeof(void *) == 8) ? CRED_PACK_WOW_BUFFER : 0;
    WCHAR u[128] = { 0 }, d[128] = { 0 }, p[128] = { 0 };
    DWORD cu = 128, cd = 128, cp = 128;
    if (!pUnpack(flags, buf, rd, u, &cu, d, &cd, p, &cp)) {
        printf("CHILD CREDUI FAIL unpack flags=%lu gle=%lu\n", (unsigned long)flags, (unsigned long)GetLastError());
        return 24;
    }
    if (wcscmp(u, L"WOWDOM\\wowuser") != 0 || wcscmp(p, L"WowPass#51") != 0) {
        printf("CHILD CREDUI FAIL mismatch u='%ls' p='%ls'\n", u, p);
        return 25;
    }

    /* Pack reply in 32-bit layout (flags=0 on 32-bit, CRED_PACK_WOW_BUFFER on 64-bit) */
    BYTE obuf[512];
    DWORD osz = sizeof obuf;
    if (!pPack(flags, (WCHAR *)L"REPDOM\\repuser", (WCHAR *)L"RepPass!51", obuf, &osz)) return 26;
    HANDLE ho = CreateFileA(out_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (ho == INVALID_HANDLE_VALUE) return 27;
    DWORD wr = 0;
    ok = WriteFile(ho, obuf, osz, &wr, NULL) && wr == osz;
    CloseHandle(ho);
    return ok ? 0 : 28;
}

static void test_nh51_credui_wow_buffer(void)
{
    HMODULE cr = LoadLibraryA("credui.dll");
    CHECK(cr != NULL, "NH-51 LoadLibraryA(credui)");
    if (!cr) return;
    typedef BOOL (WINAPI *pack_t)(DWORD, WCHAR *, WCHAR *, BYTE *, DWORD *);
    typedef BOOL (WINAPI *unpack_t)(DWORD, void *, DWORD, WCHAR *, DWORD *, WCHAR *, DWORD *, WCHAR *, DWORD *);
    pack_t pPack = (pack_t)(void *)GetProcAddress(cr, "CredPackAuthenticationBufferW");
    unpack_t pUnpack = (unpack_t)(void *)GetProcAddress(cr, "CredUnPackAuthenticationBufferW");
    CHECK(pPack && pUnpack, "NH-51 CredPack/CredUnPack exports");
    if (!pPack || !pUnpack) return;

    DWORD sz_nat = 0, sz_wow = 0;
    CHECK(!pPack(0, (WCHAR *)L"WOWDOM\\wowuser", (WCHAR *)L"WowPass#51", NULL, &sz_nat) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER, "NH-51 size query native");
    CHECK(!pPack(CRED_PACK_WOW_BUFFER, (WCHAR *)L"WOWDOM\\wowuser", (WCHAR *)L"WowPass#51", NULL, &sz_wow) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER, "NH-51 size query WOW");
    if (sizeof(void *) == 8) {
        CHECK(sz_nat == sz_wow + 28, "NH-51 x64 native=%lu wow=%lu (delta must be 28)", (unsigned long)sz_nat, (unsigned long)sz_wow);
    } else {
        CHECK(sz_nat == sz_wow, "NH-51 i386 native=%lu == wow=%lu", (unsigned long)sz_nat, (unsigned long)sz_wow);
    }

    BYTE buf_wow[512];
    DWORD cb_wow = sizeof buf_wow;
    CHECK(pPack(CRED_PACK_WOW_BUFFER, (WCHAR *)L"WOWDOM\\wowuser", (WCHAR *)L"WowPass#51", buf_wow, &cb_wow) &&
          cb_wow == sz_wow, "NH-51 pack WOW");

    WCHAR u[128] = { 0 }, d[128] = { 0 }, p[128] = { 0 };
    DWORD cu = 128, cd = 128, cp = 128;
    CHECK(pUnpack(CRED_PACK_WOW_BUFFER, buf_wow, cb_wow, u, &cu, d, &cd, p, &cp) &&
          wcscmp(u, L"WOWDOM\\wowuser") == 0 && wcscmp(p, L"WowPass#51") == 0,
          "NH-51 unpack WOW same-process");

    if (sizeof(void *) == 8) {
        /* Mismatched flag (native 64-bit unpack on 32-bit WOW buffer) MUST fail ERROR_INVALID_PARAMETER */
        cu = cd = cp = 128;
        SetLastError(0);
        CHECK(!pUnpack(0, buf_wow, cb_wow, u, &cu, d, &cd, p, &cp) && GetLastError() == ERROR_INVALID_PARAMETER,
              "NH-51 x64 native unpack rejects 32-bit WOW buffer");
    }

    /* Short buffer fails cleanly */
    cu = cd = cp = 128;
    CHECK(!pUnpack(CRED_PACK_WOW_BUFFER, buf_wow, 16, u, &cu, d, &cd, p, &cp) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "NH-51 short buffer rejected");

    /* Cross-arch 64<->32 IPC round-trip when sibling arch binary is built */
    char peer_exe[MAX_PATH];
    if (build_peer_exe_path(TRUE, peer_exe, sizeof peer_exe)) {
        char tmpdir[MAX_PATH], p_in[MAX_PATH], p_out[MAX_PATH], cmd[1024];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(p_in, sizeof p_in, "%snh51_in_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
        snprintf(p_out, sizeof p_out, "%snh51_out_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(p_in, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, buf_wow, cb_wow, &wr, NULL) && wr == cb_wow, "NH-51 write IPC bin");
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

        snprintf(cmd, sizeof cmd, "\"%s\" --child-credui \"%s\" \"%s\"", peer_exe, p_in, p_out);
        STARTUPINFOA si; PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "NH-51 spawn peer-arch child");
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "NH-51 peer-arch child finished");
            DWORD code = 99;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0, "NH-51 peer-arch child exit=%lu", (unsigned long)code);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);

            HANDLE hr = CreateFileA(p_out, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            BYTE rbuf[512]; DWORD rd = 0;
            CHECK(hr != INVALID_HANDLE_VALUE && ReadFile(hr, rbuf, sizeof rbuf, &rd, NULL) && rd >= 28,
                  "NH-51 read peer-arch reply");
            if (hr != INVALID_HANDLE_VALUE) CloseHandle(hr);
            cu = cd = cp = 128;
            DWORD ufl = (sizeof(void *) == 8) ? CRED_PACK_WOW_BUFFER : 0;
            CHECK(pUnpack(ufl, rbuf, rd, u, &cu, d, &cd, p, &cp) &&
                  wcscmp(u, L"REPDOM\\repuser") == 0 && wcscmp(p, L"RepPass!51") == 0,
                  "NH-51 64<->32 reply round-trip u='%ls' p='%ls'", u, p);
        }
        DeleteFileA(p_in);
        DeleteFileA(p_out);
    }
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (argc >= 5 && strcmp(argv[1], "--child-http") == 0) {
        unsigned port = (unsigned)atoi(argv[2]);
        HANDLE hf = CreateFileA(argv[3], GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf == INVALID_HANDLE_VALUE) return 9;
        BYTE der[4096]; DWORD rd = 0;
        BOOL ok = ReadFile(hf, der, sizeof der, &rd, NULL);
        CloseHandle(hf);
        if (!ok || !rd) return 8;
        int rc = run_child_http_server(port, der, rd, argv[4]);
        WSACleanup();
        return rc;
    }
    if (argc >= 4 && strcmp(argv[1], "--child-credui") == 0) {
        int rc = run_child_credui_ipc(argv[2], argv[3]);
        WSACleanup();
        return rc;
    }

    test_nh45_ex2_ntlm();
    test_nh46_hrootstore();
    test_nh47_export_import();
    test_nh49_wldap32_sasl_and_w1924c();
    test_nh48_nh50_chains_and_httpapi();
    test_nh51_credui_wow_buffer();
    free_shared_keys();

    WSACleanup();
    if (fails) {
        printf("TEST_NH_D5_NET_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_NH_D5_NET_1440 OK\n");
    return 0;
}
