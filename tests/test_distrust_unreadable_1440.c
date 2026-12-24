/* Wave 1440, security: a Disallowed store that is there but cannot be read is not an empty one. Bug: crypt32 skipped every key
 * it could not read, so a certificate that the user distrusts was trusted again by the next process once the key had a DACL
 * that denies reading. Now only "not found" means empty: otherwise CertGetCertificateChain fails with the registry's error, and
 * schannel and WinHTTP refuse every certificate. Also: CertControlStore(RESYNC) did nothing on a system store, so a running
 * program never saw what others distrust (and it must not replace the contexts that programs hold); a read error stayed for the
 * life of the process; first use while impersonating at identification level read nothing; WintrustGetRegPolicyFlags wrote the
 * defaults over flags it could not read; I_CertChainEngineIsDisallowedCertificate never said TRUE. And: reading a store while
 * another process changed it skipped certificates or gave them twice; TLS went on with the roots of an unreadable Root store.
 *   (no argument)                       makes the certificate and the server, starts the processes that verify
 *   check PORT EXPECTED [KEY EXPECTED]  one of those; EXPECTED: the user's engine, the machine's, TLS, each T trusted,
 *                                       D distrusted, U unreadable, - not looked at; KEY gets its access back in between
 *   hive make | EXPECTED                as check, with its own server, for a prefix whose hive files cannot be read (CT-9): "make"
 *                                       trusts the certificate as the machine, distrusts it as the user and keeps it in tt1440.pfx */
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <wintrust.h>
#include <sddl.h>
#include <winhttp.h>
#include <softpub.h>
#include <winldap.h>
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
static BOOL remove_cert(DWORD loc, const char *name, PCCERT_CONTEXT c)
{
    HCERTSTORE s = open_store(loc, name);
    BOOL ok = CertDeleteCertificateFromStore(CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, c, NULL));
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

static ULONG ldap_client(void)
{
    LDAP *l = ldap_sslinitA((char *)"127.0.0.1", port, 1);
    ULONG e = ldap_connect(l, NULL);
    ldap_unbind(l);
    return e;
}
static HRESULT webservices_client(void)   /* (no header for it in every mingw) */
{
    HMODULE ws = LoadLibraryA("webservices.dll");
#define WS(ret, name, ...) ret (WINAPI *name)(__VA_ARGS__) = (ret (WINAPI *)(__VA_ARGS__))(void *)GetProcAddress(ws, #name)
    WS(HRESULT, WsCreateChannel, ULONG, ULONG, const void *, ULONG, const void *, void **, void *);
    WS(HRESULT, WsOpenChannel, void *, const void *, const void *, void *);
    WS(HRESULT, WsCloseChannel, void *, const void *, void *);
    WS(void, WsFreeChannel, void *);
    WS(HRESULT, WsCreateMessageForChannel, void *, const void *, ULONG, void **, void *);
    WS(HRESULT, WsInitializeMessage, void *, ULONG, void *, void *);
    WS(HRESULT, WsWriteMessageStart, void *, void *, const void *, void *);
    WS(HRESULT, WsWriteMessageEnd, void *, void *, const void *, void *);
    WS(void, WsFreeMessage, void *);
    WCHAR url[64];
    struct { struct { ULONG length; WCHAR *chars; } url; void *headers, *extensions; ULONG count; void *identity; } to;
    void *ch = NULL, *msg = NULL;
    memset(&to, 0, sizeof to);
    to.url.length = (ULONG)wsprintfW(url, L"https://127.0.0.1:%u/", port); to.url.chars = url;
    static struct { ULONG type; void *properties; ULONG count; void *credential; } ssl = { 1 /* WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE */ };
    static void *bindings[] = { &ssl };
    static const struct { void *bindings; ULONG count; void *properties; ULONG property_count; } https = { bindings, 1 };   /* (without it Windows takes no https address) */
    HRESULT hr = WsCreateChannel(8 /* WS_CHANNEL_TYPE_REQUEST */, 0 /* WS_HTTP_CHANNEL_BINDING */, NULL, 0, &https, &ch, NULL);
    if (hr == S_OK) hr = WsOpenChannel(ch, &to, NULL, NULL);
    if (hr == S_OK) hr = WsCreateMessageForChannel(ch, NULL, 0, &msg, NULL);
    if (hr == S_OK) hr = WsInitializeMessage(msg, 0 /* WS_BLANK_MESSAGE */, NULL, NULL);
    if (hr == S_OK) hr = WsWriteMessageStart(ch, msg, NULL, NULL);
    if (hr == S_OK) hr = WsWriteMessageEnd(ch, msg, NULL, NULL);
    if (msg) WsFreeMessage(msg);
    if (ch) { WsCloseChannel(ch, NULL, NULL); WsFreeChannel(ch); }
    return hr;
}

/* ---- the certificate as this process sees it */
static PCCERT_CONTEXT subject;
static LONG verify_trust(void)
{
    GUID act = WINTRUST_ACTION_GENERIC_CERT_VERIFY;
    WINTRUST_CERT_INFO ci = { sizeof ci, L"tt1440", (CERT_CONTEXT *)subject };
    WINTRUST_DATA wd = { sizeof wd };
    wd.dwUIChoice = WTD_UI_NONE; wd.dwUnionChoice = WTD_CHOICE_CERT; wd.pCert = &ci;
    return WinVerifyTrust(NULL, &act, &wd);
}
static BOOL disallowed(HCERTCHAINENGINE engine)
{
    static BOOL (WINAPI *f)(HCERTCHAINENGINE, PCCERT_CONTEXT);
    if (!f) f = (BOOL (WINAPI *)(HCERTCHAINENGINE, PCCERT_CONTEXT))(void *)GetProcAddress(GetModuleHandleA("crypt32"), "I_CertChainEngineIsDisallowedCertificate");
    return f(engine, subject);
}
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
    if (want[2] == '-') return;   /* (a Root store alone) */
    CHECK(!disallowed(NULL) == (want[0] == 'T') && !disallowed(HCCE_LOCAL_MACHINE) == (want[1] == 'T'));
    LONG wvt = verify_trust();
    if (want[0] == 'T' ? wvt : !wvt) { printf("FAIL: WinVerifyTrust: %#lx, %c expected\n", wvt, want[0]); fails++; }
    ULONG ldap = ldap_client();
    HRESULT ws = webservices_client();
    if (want[2] == 'T' ? ldap || ws : !ldap || ws != (HRESULT)0x803D000A /* WS_E_SECURITY_VERIFICATION_FAILURE */) {
        printf("FAIL: TLS, %c expected: ldap %#lx, webservices %#lx\n", want[2], ldap, ws); fails++;
    }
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
static void part(int line, const char *name, const char *args)   /* a test that needs a process of its own */
{
    char a[100];
    snprintf(a, sizeof a, "%s %u %s", name, port, args);
    if (run(a)) { printf("FAIL line %d: %s\n", line, a); fails++; }
}
#define PART(name, args) part(__LINE__, name, args)
static void verify(int line, const char *what, const char *args)
{
    char a[500];
    snprintf(a, sizeof a, "check %u %s", port, args);
    if (run(a)) { printf("FAIL line %d: %s\n", line, what); fails++; }
}
#define VERIFY(what, args) verify(__LINE__, what, args)

/* ---- CertControlStore(RESYNC): another process changed the store while this one runs */
static BOOL resync(HCERTSTORE s) { return CertControlStore(s, 0, CERT_STORE_CTRL_RESYNC, NULL); }
static PCCERT_CONTEXT variant(int i)   /* the same certificate with another serial number */
{
    static const BYTE v3[] = { 0xA0, 3, 2, 1, 2, 2 };   /* [0] { INTEGER 2 }, then the serial number */
    DWORD n = subject->cbCertEncoded, k = 0;
    BYTE *d = malloc(n);
    memcpy(d, subject->pbCertEncoded, n);
    while (k + 9 < n && memcmp(d + k, v3, sizeof v3)) k++;
    d[k + 8] ^= (BYTE)i;
    PCCERT_CONTEXT c = CertCreateCertificateContext(X509_ASN_ENCODING, d, n);
    free(d);
    return c;
}
static int variant_of(PCCERT_CONTEXT c) { const CRYPT_INTEGER_BLOB *a = &c->pCertInfo->SerialNumber, *b = &subject->pCertInfo->SerialNumber; return a->pbData[a->cbData - 2] ^ b->pbData[b->cbData - 2]; }
static void put_variants(const char *name, int from, int to)
{
    for (int i = from; i <= to; i++) { PCCERT_CONTEXT c = variant(i); CHECK(c && put(CU, name, c)); CertFreeCertificateContext(c); }
}
static int count(HCERTSTORE s) { int n = 0; for (PCCERT_CONTEXT c = NULL; (c = CertEnumCertificatesInStore(s, c));) n++; return n; }
static PCCERT_CONTEXT find(HCERTSTORE s, int i)
{
    PCCERT_CONTEXT v = variant(i), c = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, v, NULL);
    CertFreeCertificateContext(v);
    return c;
}
static BOOL set_name(PCCERT_CONTEXT c, DWORD id, DWORD flags, const WCHAR *name)
{
    CRYPT_DATA_BLOB b = { (DWORD)(lstrlenW(name) + 1) * 2, (BYTE *)name };
    return CertSetCertificateContextProperty(c, id, flags, &b);
}
static BOOL name_is(PCCERT_CONTEXT c, DWORD id, const WCHAR *want)
{
    WCHAR b[64] = L""; DWORD n = sizeof b;
    return c && CertGetCertificateContextProperty(c, id, b, &n) && !lstrcmpW(b, want);
}
static void other_changes(void)   /* the other process: 2 gets another name, 5 goes, 7 comes */
{
    HCERTSTORE s = open_store(CU, "TT1440");
    CHECK(set_name(find(s, 2), CERT_FRIENDLY_NAME_PROP_ID, 0, L"theirs") && CertDeleteCertificateFromStore(find(s, 5)));
    put_variants("TT1440", 7, 7);
    CertCloseStore(s, 0);
}
/* what is still in the store stays the same object: programs hold it */
static void test_merge(void)
{
    CHECK(find_subject());
    put_variants("TT1440", 1, 6);
    HCERTSTORE s = open_store(CU, "TT1440"), other = open_store(CU, "TT1440"), rt = open_store(LM, "Root");
    unsigned seen = 0; int n = 0;
    for (PCCERT_CONTEXT c = NULL; (c = CertEnumCertificatesInStore(s, c)); n++) {
        seen |= 1u << (variant_of(c) & 31);
        if (n == 1) CHECK(resync(other));
    }
    CHECK(n == 6 && seen == 0x7E);

    PCCERT_CONTEXT two = find(s, 2), three = find(s, 3), four = find(s, 4), five = find(s, 5), c;
    CERT_KEY_CONTEXT kc = { sizeof kc, { 0x1440 }, AT_SIGNATURE }, got = { sizeof got }; DWORD gl = sizeof got;
    CHECK(CertSetCertificateContextProperty(four, CERT_KEY_CONTEXT_PROP_ID, CERT_STORE_NO_CRYPT_RELEASE_FLAG, &kc));
    CHECK(set_name(two, CERT_DESCRIPTION_PROP_ID, CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG, L"mine alone"));
    CHECK(run("changes") == 0 && count(s) == 6 && resync(s));
    CHECK(count(s) == 6 && !find(s, 5) && find(s, 7));
    CHECK(name_is(two, CERT_FRIENDLY_NAME_PROP_ID, L"theirs") && name_is(two, CERT_DESCRIPTION_PROP_ID, L"mine alone"));
    CHECK(CertGetCertificateContextProperty(four, CERT_KEY_CONTEXT_PROP_ID, &got, &gl) && got.hCryptProv == 0x1440 && got.dwKeySpec == AT_SIGNATURE);
    CHECK(set_name(three, CERT_FRIENDLY_NAME_PROP_ID, 0, L"new") && name_is(find(other, 3), CERT_FRIENDLY_NAME_PROP_ID, L"new"));
    CHECK(CertDeleteCertificateFromStore(CertDuplicateCertificateContext(three)) && !find(other, 3) && count(other) == 5);
    CHECK(resync(s) && !find(other, 3) && count(other) == 5);
    CHECK(five->cbCertEncoded == subject->cbCertEncoded);   /* (still ours) */

    /* a root that is removed is not trusted any more */
    c = CertFindCertificateInStore(rt, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, subject, NULL);
    CHECK(c && chain_state(NULL) == 'T' && resync(rt));
    CHECK(CertDeleteCertificateFromStore(c) && chain_state(NULL) == '?');
    CHECK(put(LM, "Root", subject) && chain_state(NULL) == 'T');

    /* the user's own certificates are files: a directory that cannot be read does not empty the store */
    char dir[MAX_PATH], away[MAX_PATH];
    HCERTSTORE my = open_store(CU, "MY");
    ExpandEnvironmentStringsA("%APPDATA%\\Microsoft\\SystemCertificates\\My\\Certificates", dir, sizeof dir);
    snprintf(away, sizeof away, "%s.away", dir);
    CHECK(count(my) == 1 && MoveFileA(dir, away));
    CloseHandle(CreateFileA(dir, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL));
    CHECK(!resync(my) && count(my) == 1);
    CHECK(DeleteFileA(dir) && MoveFileA(away, dir) && resync(my) && count(my) == 1);
    CertCloseStore(my, 0);
    CertCloseStore(s, 0); CertCloseStore(other, 0); CertCloseStore(rt, 0);
    RegDeleteTreeA(HKEY_CURRENT_USER, STORES "TT1440");
}
/* seen after RESYNC, and while a thread goes on with that there is no moment in which it is trusted */
static volatile LONG stop;
static DWORD WINAPI resyncer(void *store)
{
    while (!stop) resync(store);
    return 0;
}
static void test_resync(void)
{
    HCERTSTORE dis = open_store(CU, "Disallowed");
    CHECK(find_subject() && chain_state(NULL) == 'T');
    CHECK(run("distrust 0") == 0);
    CHECK(resync(dis));
    CHECK(chain_state(NULL) == 'D');
    put_variants("Disallowed", 1, 40);
    HANDLE th = CreateThread(NULL, 0, resyncer, dis, 0, NULL);
    int trusted = 0;
    for (DWORD end = GetTickCount() + 400; (int)(GetTickCount() - end) < 0;) trusted += chain_state(NULL) != 'D';
    InterlockedExchange(&stop, 1);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    CHECK(!trusted);
    CloseHandle(th); CertCloseStore(dis, 0);
}
/* ---- the store cannot be read for a moment only: what was opened before or in it recovers. The certificate is distrusted */
static void test_passing_error(void)
{
#define CERTS "CU\\Disallowed\\Certificates"
    CERT_CHAIN_ENGINE_CONFIG cfg = { sizeof cfg };
    HCERTCHAINENGINE before, within;
    HCERTSTORE dis = open_store(CU, "Disallowed");
    CHECK(find_subject() && CertCreateCertificateChainEngine(&cfg, &before));
    check("DTD");
    CHECK(set_access(CERTS, DENIED));
    CHECK(!resync(dis) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(CertCreateCertificateChainEngine(&cfg, &within));
    CHECK(chain_state(before) == 'U' && chain_state(within) == 'U');
    check("UTD");
    CHECK(set_access(CERTS, ALLOWED));
    CHECK(chain_state(before) == 'D' && chain_state(within) == 'D');
    check("DTD");
    CHECK(resync(dis));
    CertFreeCertificateChainEngine(before); CertFreeCertificateChainEngine(within); CertCloseStore(dis, 0);
}
/* the same, when the store cannot even be opened and nothing was before */
static void test_passing_error_open(void)
{
    CERT_CHAIN_ENGINE_CONFIG cfg = { sizeof cfg };
    HCERTCHAINENGINE within;
    CHECK(find_subject() && set_access("CU\\Disallowed", DENIED));
    CHECK(CertCreateCertificateChainEngine(&cfg, &within));
    CHECK(chain_state(within) == 'U' && chain_state(NULL) == 'U');
    CHECK(set_access("CU\\Disallowed", ALLOWED));
    CHECK(chain_state(within) == 'D' && chain_state(NULL) == 'D');
    CertFreeCertificateChainEngine(within);
}
/* ---- lists that another process changes while they are read. By index an entry was skipped (a distrusted certificate was
 * trusted) or read twice (a removed root stayed). The other process deletes and adds the first key of the list */
#define MOVER "00000000-"
static HANDLE start(const char *args)
{
    char self[MAX_PATH], cmd[700]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static void finish(HANDLE p)
{
    DWORD code = 99;
    CHECK(WaitForSingleObject(p, 60000) == WAIT_OBJECT_0 && GetExitCodeProcess(p, &code) && !code);
    CloseHandle(p);
}
static BOOL running(HANDLE p) { return WaitForSingleObject(p, 0) == WAIT_TIMEOUT; }
static HKEY store_key(const char *key)   /* "CU\..." or "LM\...", its Certificates */
{
    char path[300]; HKEY k = NULL;
    snprintf(path, sizeof path, STORES "%s\\Certificates", key + 3);
    LONG e = RegCreateKeyExA(key[0] == 'C' ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    CHECK(!e);
    return k;
}
static void neighbour(const char *key, DWORD ms)   /* the other process */
{
    HKEY list = store_key(key), k;
    int n = 0;
    for (DWORD end = GetTickCount() + ms; (int)(GetTickCount() - end) < 0; n++) {
        CHECK(!RegCreateKeyExA(list, MOVER, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) && !RegCloseKey(k));
        CHECK(!RegDeleteKeyA(list, MOVER));
    }
    CHECK(n > 10);
    RegCloseKey(list);
}
static void fillers(const char *key, BOOL make)   /* keys without a certificate: the way to the certificate is longer */
{
    HKEY list = store_key(key), k; char n[32];
    for (int i = 0; i < 60; i++) {
        sprintf(n, MOVER "%02d", i);
        if (!make) CHECK(!RegDeleteKeyA(list, n));
        else CHECK(!RegCreateKeyExA(list, n, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) && !RegCloseKey(k));
    }
    RegCloseKey(list);
}
static int copies(HCERTSTORE s)   /* of the certificate */
{
    int n = 0;
    for (PCCERT_CONTEXT c = NULL; (c = CertEnumCertificatesInStore(s, c));) n += CertCompareCertificate(X509_ASN_ENCODING, c->pCertInfo, subject->pCertInfo);
    return n;
}
static int copies_read(const char *key)   /* by a store that reads the key now */
{
    HKEY k; char path[300];
    snprintf(path, sizeof path, STORES "%s", key + 3);
    CHECK(!RegOpenKeyExA(key[0] == 'C' ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE, path, 0, KEY_ALL_ACCESS, &k));
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, k);
    int n = copies(s);
    CertCloseStore(s, 0); RegCloseKey(k);
    return n;
}
static void test_neighbours(void)
{
    int n = 0, trusted = 0, lost = 0, twice = 0;
    HCERTSTORE dis = open_store(CU, "Disallowed"), rt = open_store(LM, "Root");
    CHECK(find_subject() && chain_state(NULL) == 'D');
    fillers("CU\\Disallowed", TRUE);
    HANDLE p = start("neighbour CU\\Disallowed");
    for (; running(p); n++) {
        CHECK(resync(dis));
        trusted += chain_state(NULL) != 'D';
        int c = copies_read("CU\\Disallowed");
        lost += c < 1; twice += c > 1;
    }
    finish(p);
    if (trusted || lost || twice || !n) { printf("FAIL: Disallowed, %d reads: trusted %d, not read %d, twice %d\n", n, trusted, lost, twice); fails++; }
    fillers("CU\\Disallowed", FALSE);
    CHECK(remove_cert(CU, "Disallowed", subject) && chain_state(NULL) == 'T');

    n = lost = twice = 0;
    fillers("LM\\Root", TRUE);
    p = start("neighbour LM\\Root");
    for (; running(p); n++) {
        CHECK(resync(rt));
        int a = copies(rt), b = copies_read("LM\\Root");
        lost += a < 1 || b < 1; twice += a > 1 || b > 1;
    }
    finish(p);
    if (lost || twice || !n) { printf("FAIL: Root, %d reads: not read %d, twice %d\n", n, lost, twice); fails++; }
    CHECK(remove_cert(LM, "Root", subject) && chain_state(NULL) == '?');
    fillers("LM\\Root", FALSE);
    CHECK(put(LM, "Root", subject) && put(CU, "Disallowed", subject));
    CertCloseStore(dis, 0); CertCloseStore(rt, 0);
}

/* ---- stores on a key (CERT_STORE_PROV_REG): what RESYNC does to the contexts */
static void test_reg_store(void)
{
    HKEY k;
    CHECK(find_subject() && !RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TT1440", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL));
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, k), other = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, k);
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    PCCERT_CONTEXT v[4], one, two, orig;
    for (int i = 0; i < 4; i++) v[i] = variant(i);
    CHECK(CertAddCertificateContextToStore(s, v[1], CERT_STORE_ADD_ALWAYS, &one));
    CHECK(CertAddCertificateContextToStore(other, v[2], CERT_STORE_ADD_ALWAYS, NULL));
    /* a context that RESYNC brings belongs to the store (bug: hCertStore was a freed one) */
    CHECK(resync(s) && (two = find(s, 2)) != NULL);
    CHECK(two->hCertStore == one->hCertStore && count(two->hCertStore) == 2);
    /* the properties of a linked context are those of the original (bug: RESYNC gave it what was saved with the link) */
    CHECK(CertAddCertificateContextToStore(mem, v[3], CERT_STORE_ADD_ALWAYS, &orig) && set_name(orig, CERT_FRIENDLY_NAME_PROP_ID, 0, L"first"));
    CHECK(CertAddCertificateLinkToStore(s, orig, CERT_STORE_ADD_ALWAYS, NULL));
    CHECK(set_name(orig, CERT_FRIENDLY_NAME_PROP_ID, 0, L"second") && set_name(orig, CERT_DESCRIPTION_PROP_ID, 0, L"later"));
    CHECK(resync(s) && count(s) == 3);
    CHECK(name_is(orig, CERT_FRIENDLY_NAME_PROP_ID, L"second") && name_is(orig, CERT_DESCRIPTION_PROP_ID, L"later"));
    CHECK(name_is(find(s, 3), CERT_DESCRIPTION_PROP_ID, L"later"));
    /* set on a context alone, then saved with a copy: the copy's is a saved one, which goes when another store deletes it */
    HKEY k2;
    CHECK(set_name(one, CERT_DESCRIPTION_PROP_ID, CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG, L"alone"));
    CHECK(!RegCreateKeyExA(k, "copies", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k2, NULL));
    HCERTSTORE s2 = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, k2), other2;
    CHECK(CertAddCertificateContextToStore(s2, one, CERT_STORE_ADD_ALWAYS, NULL));
    other2 = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, k2);
    CHECK(name_is(find(other2, 1), CERT_DESCRIPTION_PROP_ID, L"alone"));
    CHECK(CertSetCertificateContextProperty(find(other2, 1), CERT_DESCRIPTION_PROP_ID, 0, NULL));
    CHECK(resync(s2) && !name_is(find(s2, 1), CERT_DESCRIPTION_PROP_ID, L"alone"));
    CertCloseStore(s2, 0); CertCloseStore(other2, 0); CertCloseStore(mem, 0); CertCloseStore(other, 0); CertCloseStore(s, 0);
    RegCloseKey(k2); RegCloseKey(k);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TT1440");
}

/* ---- the roots of TLS: none from a store that cannot be read, and read again at the next use */
static void tls(int line, BOOL trusted)
{
    SECURITY_STATUS st = schannel_client();
    DWORD plain = winhttp_client(0);
    ULONG ldap = ldap_client();
    HRESULT ws = webservices_client();
    if (trusted ? st || plain || ldap || ws : st != SEC_E_UNTRUSTED_ROOT || plain != ERROR_WINHTTP_SECURE_FAILURE || !ldap || ws != (HRESULT)0x800B0109 /* CERT_E_UNTRUSTEDROOT: Windows 11 26100, q1440.client.channel.https.SSL */) {
        printf("FAIL line %d: TLS, %strusted expected: schannel %#lx, WinHTTP %lu, ldap %#lx, webservices %#lx\n", line, trusted ? "" : "not ", st, plain, ldap, ws);
        fails++;
    }
}
#define TLS(trusted) tls(__LINE__, trusted)
#define ROOTS "LM\\Root\\Certificates"
static void test_root_removed(void)   /* while it cannot be read: by another process, which then denies access */
{
    HCERTSTORE rt = open_store(LM, "Root");
    CHECK(find_subject());
    TLS(TRUE);
    CHECK(run("unroot") == 0);
    CHECK(!resync(rt) && GetLastError() == ERROR_ACCESS_DENIED);
    TLS(FALSE);
    CHECK(chain_state(NULL) == 'U');
    CHECK(set_access(ROOTS, ALLOWED));
    TLS(FALSE);
    CHECK(chain_state(NULL) == '?');
    CHECK(put(LM, "Root", subject));
    TLS(TRUE);
    CertCloseStore(rt, 0);
}
static void test_root_later(const char *key)   /* denied at the first use, by TLS alone */
{
    CHECK(find_subject());
    TLS(FALSE);
    CHECK(set_access(key, ALLOWED));
    TLS(TRUE);
}

/* ---- a CA store that cannot be read makes a chain less trusted, not every chain slow */
static PCCERT_CONTEXT make_cert(const char *name);
static PCCERT_CONTEXT make_leaf(PCCERT_CONTEXT issuer)
{
    HCRYPTPROV p; CERT_INFO ci = { CERT_V3 }; BYTE name[64], serial = 7, der[2048]; DWORD nl = sizeof name, n = sizeof der, kl = 0;
    CRYPT_ALGORITHM_IDENTIFIER alg = { (char *)szOID_RSA_SHA256RSA };
    CHECK(CryptAcquireContextW(&p, L"tt1440", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0));
    CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=tt1440 leaf", CERT_X500_NAME_STR, NULL, name, &nl, NULL));
    CHECK(CryptExportPublicKeyInfo(p, AT_KEYEXCHANGE, X509_ASN_ENCODING, NULL, &kl));
    CERT_PUBLIC_KEY_INFO *key = malloc(kl);
    CHECK(CryptExportPublicKeyInfo(p, AT_KEYEXCHANGE, X509_ASN_ENCODING, key, &kl));
    ci.SerialNumber.cbData = 1; ci.SerialNumber.pbData = &serial;
    ci.SignatureAlgorithm = alg; ci.Issuer = issuer->pCertInfo->Subject; ci.Subject.cbData = nl; ci.Subject.pbData = name;
    ci.NotBefore = issuer->pCertInfo->NotBefore; ci.NotAfter = issuer->pCertInfo->NotAfter; ci.SubjectPublicKeyInfo = *key;
    CHECK(CryptSignAndEncodeCertificate(p, AT_KEYEXCHANGE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, der, &n));
    free(key); CryptReleaseContext(p, 0);
    return CertCreateCertificateContext(X509_ASN_ENCODING, der, n);
}
static void key_of(PCCERT_CONTEXT c, char *key)   /* its key is appended */
{
    BYTE sha[20]; DWORD n = sizeof sha;
    CHECK(CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, sha, &n));
    for (int i = 0; i < 20; i++) sprintf(key + strlen(key), "%02X", sha[i]);
}
static DWORD leaf_errors(PCCERT_CONTEXT leaf)
{
    CERT_CHAIN_PARA para = { sizeof para }; PCCERT_CHAIN_CONTEXT ch;
    CHECK(CertGetCertificateChain(NULL, leaf, NULL, NULL, &para, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &ch));
    DWORD e = ch->TrustStatus.dwErrorStatus;
    CertFreeCertificateChain(ch);
    return e;
}
static double fastest_chain(void)   /* of 60, in microseconds */
{
    LARGE_INTEGER f, a, b; double best = 1e9;
    QueryPerformanceFrequency(&f);
    for (int i = 0; i < 60; i++) {
        QueryPerformanceCounter(&a);
        CHECK(chain_state(NULL) == 'T');
        QueryPerformanceCounter(&b);
        double us = (double)(b.QuadPart - a.QuadPart) * 1e6 / (double)f.QuadPart;
        if (us < best) best = us;
    }
    return best;
}
static void test_ca_unreadable(void)
{
    char key[100] = "CU\\CA\\Certificates\\";
    CHECK(find_subject());
    PCCERT_CONTEXT ca = make_cert("CN=tt1440 CA"), leaf = make_leaf(ca);
    key_of(ca, key);
    CHECK(put(CU, "CA", ca));
    put_variants("CA", 1, 40);
    CHECK(leaf_errors(leaf) == CERT_TRUST_IS_UNTRUSTED_ROOT);
    double whole = fastest_chain();
    CHECK(set_access(key, DENIED));
    HCERTSTORE s = open_store(CU, "CA");
    CHECK(!resync(s) && GetLastError() == ERROR_ACCESS_DENIED);
    double denied = fastest_chain();
    if (denied > 8 * whole) { printf("FAIL: a chain takes %.0f us, %.0f with an unreadable CA entry\n", whole, denied); fails++; }
    CHECK(set_access(key, ALLOWED));
    CHECK(leaf_errors(leaf) == CERT_TRUST_IS_UNTRUSTED_ROOT);
    CertCloseStore(s, 0);
    /* the same when it could not be read from the start */
    CHECK(set_access(key, DENIED) && run("leaf") == 0 && set_access(key, ALLOWED));
    CertFreeCertificateContext(ca); CertFreeCertificateContext(leaf);
    RegDeleteTreeA(HKEY_CURRENT_USER, STORES "CA");
}
static void test_leaf(void)
{
    char key[100] = "CU\\CA\\Certificates\\";
    HCERTSTORE s = open_store(CU, "CA");
    PCCERT_CONTEXT ca = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_A, "tt1440 CA", NULL);
    CHECK(find_subject() && !ca);
    HKEY k; char name[64];
    /* the denied key is the one that cannot be opened */
    HKEY list = store_key("CU\\CA");
    for (DWORD i = 0; !RegEnumKeyA(list, i, name, sizeof name); i++)
        if (!RegOpenKeyExA(list, name, 0, KEY_READ, &k)) RegCloseKey(k); else strcat(key, name);
    RegCloseKey(list);
    CHECK(chain_state(NULL) == 'T' && set_access(key, ALLOWED));
    CHECK(chain_state(NULL) == 'T' && (ca = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_A, "tt1440 CA", NULL)));
    CHECK(set_access(key, DENIED));
    CertCloseStore(s, 0);
}

/* ---- another thread gives and takes the token of a thread that is in a call of crypt32 (bug: the token taken came back, the
 * token given was not seen) */
static volatile LONG chains;
static DWORD WINAPI chain_loop(void *arg)
{
    (void)arg;
    while (!stop) { if (chain_state(NULL) != 'T') InterlockedIncrement(&chains); }
    return 0;
}
static void test_token(void)
{
    HANDLE self, imp, t, th; int back = 0, unseen = 0;
    CHECK(find_subject() && chain_state(NULL) == 'T');
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &self));
    CHECK(DuplicateTokenEx(self, MAXIMUM_ALLOWED, NULL, SecurityIdentification, TokenImpersonation, &imp));
    CHECK((th = CreateThread(NULL, 0, chain_loop, NULL, 0, NULL)) != NULL);
    for (DWORD end = GetTickCount() + 400; (int)(GetTickCount() - end) < 0;) {
        CHECK(SetThreadToken(&th, imp));
        for (int i = 0; i < 40; i++) if (OpenThreadToken(th, TOKEN_QUERY, TRUE, &t)) CloseHandle(t); else unseen++;
        CHECK(SetThreadToken(&th, NULL));
        for (int i = 0; i < 40; i++) if (OpenThreadToken(th, TOKEN_QUERY, TRUE, &t)) { CloseHandle(t); back++; }
    }
    InterlockedExchange(&stop, 1);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    if (back || unseen || chains) { printf("FAIL: a token taken came back %d times, one given was not seen %d times, chains wrong %ld\n", back, unseen, chains); fails++; }
    CloseHandle(th); CloseHandle(imp); CloseHandle(self);
}

/* ---- a verdict about a file that is under way while its signer becomes distrusted is not kept for later */
static WCHAR signed_exe[MAX_PATH];
static BOOL sign(void)
{
#pragma pack(push, 8)
    struct { DWORD cb; LPCWSTR name; HANDLE h; } fi = { sizeof fi, signed_exe, NULL };
    DWORD index = 0;
    struct { DWORD cb; DWORD *index; DWORD choice; void *file; } si = { sizeof si, &index, 1 /* SIGNER_SUBJECT_FILE */, &fi };
    struct { DWORD cb; PCCERT_CONTEXT cert; DWORD policy; HCERTSTORE store; } cs = { sizeof cs, subject, 1 /* SIGNER_CERT_POLICY_STORE */, NULL };
    struct { DWORD cb, choice; void *store; HWND wnd; } sc = { sizeof sc, 2 /* SIGNER_CERT_STORE */, &cs, NULL };
    struct { DWORD cb; ALG_ID hash; DWORD attr; void *code; PCRYPT_ATTRIBUTES a, u; } sg = { sizeof sg, CALG_SHA_256, 0, NULL, NULL, NULL };
#pragma pack(pop)
    WCHAR self[MAX_PATH], tmp[MAX_PATH];
    HRESULT (WINAPI *f)(void *, void *, void *, void *, LPCWSTR, PCRYPT_ATTRIBUTES, void *) = (void *)GetProcAddress(LoadLibraryA("mssign32.dll"), "SignerSign");
    GetModuleFileNameW(NULL, self, MAX_PATH); GetTempPathW(MAX_PATH, tmp);
    wsprintfW(signed_exe, L"%stt1440_%lu.exe", tmp, GetCurrentProcessId());
    return CopyFileW(self, signed_exe, FALSE) && f(&si, &sc, &sg, NULL, NULL, NULL, NULL) == S_OK;
}
static LONG verify_file(void)
{
    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO fi = { sizeof fi, signed_exe };
    WINTRUST_DATA wd = { sizeof wd };
    wd.dwUIChoice = WTD_UI_NONE; wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi;
    return WinVerifyTrust(NULL, &act, &wd);
}
static volatile LONG verified;
static DWORD WINAPI verifier(void *arg)
{
    (void)arg;
    while (!stop) { verify_file(); InterlockedIncrement(&verified); }
    return 0;
}
static void test_verdict(void)
{
    int kept = 0;
    LARGE_INTEGER a, b, now;
    CHECK(find_subject() && sign());
    HCERTSTORE dis = open_store(CU, "Disallowed");
    CHECK(verify_file() == 0 && CertAddCertificateContextToStore(dis, subject, CERT_STORE_ADD_ALWAYS, NULL) && verify_file());
    CHECK(remove_cert(CU, "Disallowed", subject));
    QueryPerformanceCounter(&a); CHECK(verify_file() == 0); QueryPerformanceCounter(&b);   /* the time that one takes */
    HANDLE th = CreateThread(NULL, 0, verifier, NULL, 0, NULL);
    for (int i = 0; i < 300; i++) {
        CHECK(CertAddCertificateContextToStore(dis, subject, CERT_STORE_ADD_ALWAYS, NULL));
        kept += !verify_file();
        LONG at = verified;
        while (verified - at < 2) Sleep(0);   /* the one under way has ended */
        kept += !verify_file();
        CHECK(remove_cert(CU, "Disallowed", subject));
        LONGLONG until;   /* the next is made while the thread looks at the file again */
        QueryPerformanceCounter(&now);
        for (until = now.QuadPart + (b.QuadPart - a.QuadPart) * (i % 100) / 100; now.QuadPart < until;) QueryPerformanceCounter(&now);
    }
    InterlockedExchange(&stop, 1);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    if (kept) { printf("FAIL: a file of a distrusted signer was trusted %d times\n", kept); fails++; }
    CloseHandle(th); CertCloseStore(dis, 0); DeleteFileW(signed_exe);
}
/* ---- the lists are the process's: the first use is by a thread whose token may read nothing. Its token stays */
static void test_impersonating(SECURITY_IMPERSONATION_LEVEL level, const char *want)
{
    HKEY k; HANDLE t;
    CHECK(find_subject() && ImpersonateSelf(level));
    check(want);
    LONG e = RegOpenKeyExA(HKEY_CURRENT_USER, "Software", 0, KEY_READ, &k);
    CHECK(e == (level == SecurityAnonymous ? ERROR_CANT_OPEN_ANONYMOUS : ERROR_BAD_IMPERSONATION_LEVEL));
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) == (level != SecurityAnonymous));
    CHECK(RevertToSelf());
}

static PCCERT_CONTEXT make_cert(const char *cn)
{
    BYTE name[64], san[128], ip[4] = { 127, 0, 0, 1 }; DWORD nl = sizeof name, sl = sizeof san;
    CERT_ALT_NAME_ENTRY alt[2]; memset(alt, 0, sizeof alt);
    alt[0].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS; alt[0].IPAddress.cbData = 4; alt[0].IPAddress.pbData = ip;
    alt[1].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME; alt[1].pwszDNSName = (LPWSTR)L"localhost";
    CERT_ALT_NAME_INFO ai = { 2, alt };
    CHECK(CertStrToNameA(X509_ASN_ENCODING, cn, CERT_X500_NAME_STR, NULL, name, &nl, NULL));
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &ai, san, &sl));
    CERT_EXTENSION x = { (char *)szOID_SUBJECT_ALT_NAME2, FALSE, { sl, san } };
    CERT_EXTENSIONS xs = { 1, &x };
    HCRYPTPROV p; HCRYPTKEY k;
    if (CryptAcquireContextW(&p, L"tt1440", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0)) CHECK(CryptGetUserKey(p, AT_KEYEXCHANGE, &k));   /* (one key for all) */
    else CHECK(CryptAcquireContextW(&p, L"tt1440", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) && CryptGenKey(p, AT_KEYEXCHANGE, 2048u << 16, &k));
    CRYPT_KEY_PROV_INFO kpi = { (LPWSTR)L"tt1440", (LPWSTR)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    CERT_NAME_BLOB subj = { nl, name };
    PCCERT_CONTEXT c = CertCreateSelfSignCertificate(p, &subj, 0, &kpi, NULL, NULL, NULL, &xs);
    CryptDestroyKey(k); CryptReleaseContext(p, 0);
    return c;
}

static void serve(PCCERT_CONTEXT c)
{
    struct sockaddr_in a = { AF_INET }; int al = sizeof a;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    listener = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(c && !bind(listener, (struct sockaddr *)&a, sizeof a) && !listen(listener, 8) && !getsockname(listener, (struct sockaddr *)&a, &al));
    port = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0, server, (void *)c, 0, NULL));
}
/* Bug (CT-9): a hive file that could not be read at the start gave a registry without any Disallowed key, "not found" */
static void test_hive(const char *want)
{
    static BYTE pfx[16384]; CRYPT_DATA_BLOB b = { sizeof pfx, pfx }; DWORD n = 0;
    if (!strcmp(want, "make")) {
        HCRYPTPROV p; HCRYPTKEY k;
        CHECK(CryptAcquireContextW(&p, L"tt1440", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) && CryptGenKey(p, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &k));
        CryptDestroyKey(k); CryptReleaseContext(p, 0);
        PCCERT_CONTEXT c = make_cert("CN=tt1440");
        HCERTSTORE m = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(CertAddCertificateContextToStore(m, c, CERT_STORE_ADD_ALWAYS, NULL) && PFXExportCertStoreEx(m, &b, L"x", NULL, EXPORT_PRIVATE_KEYS));
        HANDLE f = CreateFileA("tt1440.pfx", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(WriteFile(f, pfx, b.cbData, &n, NULL) && CloseHandle(f));
        CHECK(put(LM, "Root", c) && put(CU, "Disallowed", c));
        return;
    }
    HANDLE f = CreateFileA("tt1440.pfx", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ReadFile(f, pfx, sizeof pfx, &n, NULL) && CloseHandle(f));
    b.cbData = n;
    subject = CertEnumCertificatesInStore(PFXImportCertStore(&b, L"x", PKCS12_NO_PERSIST_KEY), NULL);
    CHECK(subject);
    if (fails) return;
    serve(subject);
    check(want);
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
    if (argc > 2 && !strcmp(argv[1], "hive")) {
        test_hive(argv[2]);
        if (!fails) printf("HIVE OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "distrust")) return !find_subject() || !put(CU, "Disallowed", subject);
    if (argc > 1 && !strcmp(argv[1], "resync")) { test_resync(); return fails; }
    if (argc > 1 && !strcmp(argv[1], "merge")) { test_merge(); return fails; }
    if (argc > 1 && !strcmp(argv[1], "changes")) { CHECK(find_subject()); other_changes(); return fails; }
    if (argc > 2 && !strcmp(argv[1], "neighbour")) { neighbour(argv[2], 600); return fails; }
    if (argc > 1 && !strcmp(argv[1], "unroot")) {
        CHECK(find_subject() && remove_cert(LM, "Root", subject));
        CHECK(set_access(ROOTS, DENIED));
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "leaf")) { test_leaf(); return fails; }
    if (argc > 2) port = (WORD)atoi(argv[2]);
    if (argc > 2 && !strcmp(argv[1], "neighbours")) { test_neighbours(); return fails; }
    if (argc > 2 && !strcmp(argv[1], "reg-store")) { test_reg_store(); return fails; }
    if (argc > 2 && !strcmp(argv[1], "root-removed")) { test_root_removed(); return fails; }
    if (argc > 3 && !strcmp(argv[1], "root-later")) { test_root_later(argv[3]); return fails; }
    if (argc > 2 && !strcmp(argv[1], "ca")) { test_ca_unreadable(); return fails; }
    if (argc > 2 && !strcmp(argv[1], "token")) { test_token(); return fails; }
    if (argc > 2 && !strcmp(argv[1], "verdict")) { test_verdict(); return fails; }
    if (argc > 2 && !strcmp(argv[1], "passing")) { test_passing_error(); return fails; }
    if (argc > 2 && !strcmp(argv[1], "passing-open")) { test_passing_error_open(); return fails; }
    if (argc > 4 && !strcmp(argv[1], "impersonating")) { test_impersonating((SECURITY_IMPERSONATION_LEVEL)atoi(argv[3]), argv[4]); return fails; }

    PCCERT_CONTEXT c = make_cert("CN=tt1440");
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
    PART("impersonating", "1 TTT");   /* SecurityIdentification */
    PART("impersonating", "0 TTT");   /* SecurityAnonymous */
    PART("reg-store", "");
    PART("ca", "");
    PART("token", "");
    PART("verdict", "");
    PART("root-removed", "");
    CHECK(set_access(ROOTS, DENIED));
    PART("root-later", ROOTS);
    CHECK(set_access("LM\\Root", DENIED));
    PART("root-later", "LM\\Root");
    CHECK(remove_cert(LM, "Root", c) && put(LM, "AuthRoot", c) && set_access("LM\\AuthRoot\\Certificates", DENIED));
    PART("root-later", "LM\\AuthRoot\\Certificates");
    CHECK(remove_cert(LM, "AuthRoot", c) && put(LM, "Root", c));
    PART("merge", "");
    PART("resync", "");
    VERIFY("distrusted by the user", "DTD");
    PART("impersonating", "1 DTD");
    PART("neighbours", "");
    PART("passing", "");
    PART("passing-open", "");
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
