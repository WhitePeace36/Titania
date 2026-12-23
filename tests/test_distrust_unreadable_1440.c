/* Wave 1440, security: a Disallowed store that is there but cannot be read is not an empty one. Bug: crypt32 skipped every key
 * it could not read, so a certificate that the user distrusts was trusted again by the next process once the key had a DACL
 * that denies reading. Now only "not found" means empty: otherwise CertGetCertificateChain fails with the registry's error, and
 * schannel and WinHTTP refuse every certificate. Also: CertControlStore(RESYNC) did nothing on a system store, so a running
 * program never saw what others distrust; WintrustGetRegPolicyFlags wrote the defaults over flags it could not read.
 *   (no argument)                       makes the certificate and the server, starts the processes that verify
 *   check PORT EXPECTED [KEY EXPECTED]  one of those; EXPECTED: the user's engine, the machine's, TLS, each T trusted,
 *                                       D distrusted, U unreadable, - not looked at; KEY gets its access back in between */
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <wintrust.h>
#include <sddl.h>
#include <winhttp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { SetLastError(0xBADF00D); if (!(c)) { printf("FAIL line %d: %s (error %#lx)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define STORES "Software\\Microsoft\\SystemCertificates\\"
#define CU CERT_SYSTEM_STORE_CURRENT_USER
#define LM CERT_SYSTEM_STORE_LOCAL_MACHINE

static WORD port;
static HCERTSTORE open_store(DWORD loc, const char *name) { return CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0, loc, name); }
static BOOL put(DWORD loc, const char *name, PCCERT_CONTEXT c)
{
    HCERTSTORE s = open_store(loc, name);
    BOOL ok = CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_REPLACE_EXISTING, NULL);
    CertCloseStore(s, 0);
    return ok;
}
static BOOL set_access_at(HKEY root, const char *path, const char *sddl)
{
    HKEY k; PSECURITY_DESCRIPTOR sd;
    LONG r = RegOpenKeyExA(root, path, 0, WRITE_DAC, &k);
    if (!r) {
        ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, NULL);
        r = RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd);
        LocalFree(sd); RegCloseKey(k);
    }
    SetLastError(r);
    return !r;
}
/* "CU\..." or "LM\...", below SystemCertificates */
static BOOL set_access(const char *key, const char *sddl)
{
    char path[300];
    snprintf(path, sizeof path, STORES "%s", key + 3);
    return set_access_at(key[0] == 'C' ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE, path, sddl);
}
#define DENIED "D:P(D;CI;KA;;;WD)"
#define ALLOWED "D:P(A;CI;KA;;;WD)"

/* ---- TLS: the handshake on one side; what schannel says about it */
static SECURITY_STATUS shake(SOCKET s, CredHandle *cred, CtxtHandle *ctx, BOOL server, BYTE *in, DWORD *have)
{
    SECURITY_STATUS st = SEC_I_CONTINUE_NEEDED;
    BYTE out[16384]; ULONG attr; TimeStamp ts; BOOL first = TRUE, receive = server;
    while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
        if (receive && (!*have || st == SEC_E_INCOMPLETE_MESSAGE)) {
            int r = recv(s, (char *)in + *have, 16384 - *have, 0);
            if (r <= 0) return SEC_E_INTERNAL_ERROR;
            *have += r;
        }
        SecBuffer ib[2] = { { *have, SECBUFFER_TOKEN, in }, { 0, SECBUFFER_EMPTY, NULL } }, ob = { sizeof out, SECBUFFER_TOKEN, out };
        SecBufferDesc id = { SECBUFFER_VERSION, 2, ib }, od = { SECBUFFER_VERSION, 1, &ob };
        st = server ? AcceptSecurityContext(cred, first ? NULL : ctx, &id, 0, SECURITY_NATIVE_DREP, ctx, &od, &attr, &ts)
                    : InitializeSecurityContextA(cred, first ? NULL : ctx, (char *)"localhost", 0, 0, SECURITY_NATIVE_DREP, first ? NULL : &id, 0, ctx, &od, &attr, &ts);
        receive = TRUE;
        if (st == SEC_E_INCOMPLETE_MESSAGE) continue;
        first = FALSE;
        if ((st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED) && ob.cbBuffer) send(s, (char *)out, ob.cbBuffer, 0);
        DWORD left = ib[1].BufferType == SECBUFFER_EXTRA ? ib[1].cbBuffer : 0;
        memmove(in, in + *have - left, left);
        *have = left;
    }
    return st;
}
static SOCKET listener;
static DWORD WINAPI server(void *cert)   /* answers every request with "ok" */
{
    static BYTE in[16384];
    PCCERT_CONTEXT c = cert;
    SCHANNEL_CRED sc = { SCHANNEL_CRED_VERSION, 1, &c };
    CredHandle cred; TimeStamp ts;
    CHECK(AcquireCredentialsHandleA(NULL, (char *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &cred, &ts) == SEC_E_OK);
    for (SOCKET s; (s = accept(listener, NULL, NULL)) != INVALID_SOCKET; closesocket(s)) {
        CtxtHandle ctx; DWORD have = 0, wait = 3000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&wait, sizeof wait);
        if (shake(s, &cred, &ctx, TRUE, in, &have) != SEC_E_OK) continue;
        for (;;) {
            SecBuffer b[4] = { { have, SECBUFFER_DATA, in }, { 0, 0, NULL }, { 0, 0, NULL }, { 0, 0, NULL } };
            SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
            SECURITY_STATUS st = have ? DecryptMessage(&ctx, &d, 0, NULL) : SEC_E_INCOMPLETE_MESSAGE;
            if (st == SEC_E_OK) {
                static const char text[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                SecPkgContext_StreamSizes z; BYTE m[512];
                QueryContextAttributesA(&ctx, SECPKG_ATTR_STREAM_SIZES, &z);
                memcpy(m + z.cbHeader, text, sizeof text - 1);
                SecBuffer e[4] = { { z.cbHeader, SECBUFFER_STREAM_HEADER, m }, { sizeof text - 1, SECBUFFER_DATA, m + z.cbHeader },
                                   { z.cbTrailer, SECBUFFER_STREAM_TRAILER, m + z.cbHeader + sizeof text - 1 }, { 0, SECBUFFER_EMPTY, NULL } };
                SecBufferDesc ed = { SECBUFFER_VERSION, 4, e };
                if (EncryptMessage(&ctx, 0, &ed, 0) == SEC_E_OK) send(s, (char *)m, e[0].cbBuffer + e[1].cbBuffer + e[2].cbBuffer, 0);
                break;
            }
            int r = st == SEC_E_INCOMPLETE_MESSAGE ? recv(s, (char *)in + have, sizeof in - have, 0) : 0;
            if (r <= 0) break;
            have += r;
        }
        DeleteSecurityContext(&ctx);
    }
    return 0;
}
static SECURITY_STATUS schannel_client(void)
{
    static BYTE in[16384];
    SCHANNEL_CRED sc = { SCHANNEL_CRED_VERSION };
    struct sockaddr_in a = { AF_INET, htons(port) };
    CredHandle cred; CtxtHandle ctx; TimeStamp ts; DWORD have = 0;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!connect(s, (struct sockaddr *)&a, sizeof a));
    CHECK(AcquireCredentialsHandleA(NULL, (char *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, &ts) == SEC_E_OK);
    SECURITY_STATUS st = shake(s, &cred, &ctx, FALSE, in, &have);
    if (st == SEC_E_OK) DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred); closesocket(s);
    return st;
}
static DWORD winhttp_client(DWORD ignore)   /* 0 or the error */
{
    HINTERNET s = WinHttpOpen(L"t", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0), c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
    if (ignore) CHECK(WinHttpSetOption(r, WINHTTP_OPTION_SECURITY_FLAGS, &ignore, sizeof ignore));
    DWORD e = WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) ? 0 : GetLastError();
    WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    return e;
}

/* ---- the certificate as this process sees it */
static PCCERT_CONTEXT subject;
static char chain_state(HCERTCHAINENGINE engine)
{
    CERT_CHAIN_PARA para = { sizeof para };
    PCCERT_CHAIN_CONTEXT ch = (PCCERT_CHAIN_CONTEXT)-1;
    SetLastError(0);
    if (!CertGetCertificateChain(engine, subject, NULL, NULL, &para, 0, NULL, &ch)) return !ch && GetLastError() == ERROR_ACCESS_DENIED ? 'U' : '?';
    DWORD e = ch->TrustStatus.dwErrorStatus;
    CertFreeCertificateChain(ch);
    return e & CERT_TRUST_IS_EXPLICIT_DISTRUST ? 'D' : e ? '?' : 'T';
}
static void expect(const char *what, char is, char want)
{
    if (want != '-' && is != want) { printf("FAIL: %s: %c, expected %c\n", what, is, want); fails++; }
}
static void check(const char *want)
{
    CERT_CHAIN_ENGINE_CONFIG cfg = { sizeof cfg };
    HCERTCHAINENGINE own = NULL;
    expect("the user's engine", chain_state(NULL), want[0]);
    expect("the user's engine again", chain_state(HCCE_CURRENT_USER), want[0]);
    expect("the machine's engine", chain_state(HCCE_LOCAL_MACHINE), want[1]);
    CHECK(CertCreateCertificateChainEngine(&cfg, &own));
    expect("an engine of its own", chain_state(own), want[0]);
    CertFreeCertificateChainEngine(own);
    if (want[2] == '-') return;
    SECURITY_STATUS st = schannel_client();
    DWORD plain = winhttp_client(0), ignoring = winhttp_client(SECURITY_FLAG_IGNORE_UNKNOWN_CA);
    if (want[2] == 'T' ? st || plain || ignoring : st != SEC_E_UNTRUSTED_ROOT || plain != ERROR_WINHTTP_SECURE_FAILURE || ignoring != ERROR_WINHTTP_SECURE_FAILURE) {
        printf("FAIL: TLS, %c expected: schannel %#lx, WinHTTP %lu, with unknown issuers allowed %lu\n", want[2], st, plain, ignoring); fails++;
    }
}
static BOOL find_subject(void)
{
    HCERTSTORE my = open_store(CU, "MY");
    subject = CertFindCertificateInStore(my, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_A, "tt1440", NULL);
    CertCloseStore(my, 0);
    return subject != NULL;
}

static int run(const char *args)   /* another process of this program */
{
    char self[MAX_PATH], cmd[700]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return (int)code;
}
static void verify(int line, const char *what, const char *args)
{
    char a[500];
    snprintf(a, sizeof a, "check %u %s", port, args);
    if (run(a)) { printf("FAIL line %d: %s\n", line, what); fails++; }
}
#define VERIFY(what, args) verify(__LINE__, what, args)

/* ---- another process distrusts the certificate while this one runs: seen after CertControlStore(RESYNC), and while a thread goes
 * on with that there is no moment in which it is trusted */
static volatile LONG stop;
static DWORD WINAPI resyncer(void *store)
{
    while (!stop) CertControlStore(store, 0, CERT_STORE_CTRL_RESYNC, NULL);
    return 0;
}
static void test_resync(void)
{
    HCERTSTORE dis = open_store(CU, "Disallowed");
    CHECK(find_subject() && chain_state(NULL) == 'T');
    CHECK(run("distrust 0") == 0);
    CHECK(CertControlStore(dis, 0, CERT_STORE_CTRL_RESYNC, NULL));
    CHECK(chain_state(NULL) == 'D');
    HANDLE th = CreateThread(NULL, 0, resyncer, dis, 0, NULL);
    int trusted = 0;
    for (DWORD end = GetTickCount() + 400; (int)(GetTickCount() - end) < 0;) trusted += chain_state(NULL) != 'D';
    InterlockedExchange(&stop, 1);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    CHECK(!trusted);
    CloseHandle(th); CertCloseStore(dis, 0);
}

static PCCERT_CONTEXT make_cert(void)
{
    BYTE name[64], san[128], ip[4] = { 127, 0, 0, 1 }; DWORD nl = sizeof name, sl = sizeof san;
    CERT_ALT_NAME_ENTRY alt[2]; memset(alt, 0, sizeof alt);
    alt[0].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS; alt[0].IPAddress.cbData = 4; alt[0].IPAddress.pbData = ip;
    alt[1].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME; alt[1].pwszDNSName = (LPWSTR)L"localhost";
    CERT_ALT_NAME_INFO ai = { 2, alt };
    CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=tt1440", CERT_X500_NAME_STR, NULL, name, &nl, NULL));
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &ai, san, &sl));
    CERT_EXTENSION x = { (char *)szOID_SUBJECT_ALT_NAME2, FALSE, { sl, san } };
    CERT_EXTENSIONS xs = { 1, &x };
    HCRYPTPROV p; HCRYPTKEY k;
    CHECK(CryptAcquireContextW(&p, L"tt1440", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) && CryptGenKey(p, AT_KEYEXCHANGE, 2048u << 16, &k));
    CRYPT_KEY_PROV_INFO kpi = { (LPWSTR)L"tt1440", (LPWSTR)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    CERT_NAME_BLOB subj = { nl, name };
    PCCERT_CONTEXT c = CertCreateSelfSignCertificate(p, &subj, 0, &kpi, NULL, NULL, NULL, &xs);
    CryptDestroyKey(k); CryptReleaseContext(p, 0);
    return c;
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    setvbuf(stdout, NULL, _IONBF, 0);
    WSAStartup(0x202, &wsa);
    if (argc > 3 && !strcmp(argv[1], "check")) {
        port = (WORD)atoi(argv[2]);
        CHECK(find_subject());
        check(argv[3]);
        if (argc > 5) { CHECK(set_access(argv[4], ALLOWED)); check(argv[5]); }
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "distrust")) return !find_subject() || !put(CU, "Disallowed", subject);
    if (argc > 1 && !strcmp(argv[1], "resync")) { test_resync(); return fails; }

    PCCERT_CONTEXT c = make_cert();
    struct sockaddr_in a = { AF_INET }; int al = sizeof a;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    listener = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(c && !bind(listener, (struct sockaddr *)&a, sizeof a) && !listen(listener, 8) && !getsockname(listener, (struct sockaddr *)&a, &al));
    if (fails) return 1;
    port = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0, server, (void *)c, 0, NULL));

    BYTE sha[20]; DWORD n = sizeof sha; char one[100] = "CU\\Disallowed\\Certificates\\";
    CHECK(CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, sha, &n));
    for (int i = 0; i < 20; i++) sprintf(one + strlen(one), "%02X", sha[i]);

    CHECK(put(CU, "MY", c) && put(LM, "Root", c));
    RegDeleteTreeA(HKEY_CURRENT_USER, STORES "Disallowed"); RegDeleteTreeA(HKEY_LOCAL_MACHINE, STORES "Disallowed");
    VERIFY("no Disallowed store", "TTT");
    CHECK(run("resync") == 0);
    VERIFY("distrusted by the user", "DTD");
    CHECK(set_access("CU\\Disallowed", DENIED));
    VERIFY("the store cannot be read", "UTD");
    VERIFY("the store cannot be read, then it can", "UTD CU\\Disallowed DTD");
    CHECK(set_access("CU\\Disallowed\\Certificates", DENIED));
    VERIFY("its Certificates key cannot be read", "UTD CU\\Disallowed\\Certificates DTD");
    CHECK(set_access(one, DENIED));
    VERIFY("the certificate's key cannot be read", "UTD");
    CHECK(set_access(one, ALLOWED));
    VERIFY("all can be read again", "DTD");
    CHECK(!RegDeleteTreeA(HKEY_CURRENT_USER, STORES "Disallowed") && put(LM, "Disallowed", c));
    VERIFY("distrusted by the machine", "DDD");
    CHECK(set_access("LM\\Disallowed", DENIED));
    VERIFY("the machine's store cannot be read", "UUD LM\\Disallowed DDD");
    CHECK(!RegDeleteTreeA(HKEY_LOCAL_MACHINE, STORES "Disallowed"));
    VERIFY("no Disallowed store any more", "TTT");
    /* a Root store may hold the restrictions of a root */
    CHECK(put(CU, "Root", c) && set_access("CU\\Root", DENIED));
    VERIFY("the user's Root store cannot be read", "UT-");
    CHECK(set_access("CU\\Root", ALLOWED));

    /* the policy flags: readable again, they are what they were */
#define POLICY "Software\\Microsoft\\Windows\\CurrentVersion\\WinTrust\\Trust Providers\\Software Publishing"
    DWORD flags = 0;
    CHECK(WintrustSetRegPolicyFlags(0x23E00) && set_access_at(HKEY_CURRENT_USER, POLICY, "D:P(D;;0x1;;;WD)(A;;KA;;;WD)"));   /* KEY_QUERY_VALUE denied */
    WintrustGetRegPolicyFlags(&flags);
    CHECK(set_access_at(HKEY_CURRENT_USER, POLICY, ALLOWED));
    WintrustGetRegPolicyFlags(&flags);
    CHECK(flags == 0x23E00);

    closesocket(listener);
    if (fails) { printf("%d failed\n", fails); return 1; }
    printf("TEST_DISTRUST_UNREADABLE_1440 OK\n");
    return 0;
}
