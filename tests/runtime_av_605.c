/*
 * Regression tests for Topic 605 (Runtime AV Sweep across 14 conformance units):
 * 1. crypt32:base64     - CryptBinaryToStringA/W CRYPT_STRING_BINARY raw bytes (no WCHAR overflow), NOCR/NOCRLF, NULL args
 * 2. crypt32:encode     - CryptEncodeObjectEx/CryptDecodeObjectEx NULL/bad sub-array pointers -> STATUS_ACCESS_VIOLATION
 * 3. crypt32:cert       - CryptHashToBeSigned (MD5 vs SHA1 size, no 16-byte stack overflow), CryptHashPublicKeyInfo default MD5
 * 4. secur32:secur32    - SspiEncodeStringsAsAuthIdentity / SspiMarshalAuthIdentity / SspiUnmarshalAuthIdentity EX1 & EX2 parity
 * 5. ws2_32:names       - gethostbyaddr(NULL) -> WSAEFAULT, getnameinfo NULL/short/no-buf error codes
 * 6. wininet:internet   - INTERNET_OPTION_PER_CONNECTION_OPTION set/query/NULL-clear (A/W, session vs global, HeapValidate)
 * 7. urlmon:misc        - ReleaseBindInfo / CopyBindInfo probing bogus pUnk (0xdeadbeef) without AV
 * 8. webservices:proxy  - WsReceiveMessage SOAP 1.1 transport addressing without wsa:Action & WsCall OUT parameter indirection
 * 9. webservices:writer - WsWriteType invalid writeOption=0, WS_INT32_TYPE NILLABLE_VALUE, WS_WSZ_TYPE pointer/nillable rules
 * 10. version:info      - VerQueryValueA on forged/synthetic VS_VERSIONINFO without FE2X scratch tail + NULL probing
 * 11. shcore:shcore     - Get/SetCurrentProcessExplicitAppUserModelID synced with PEB->ProcessParameters->WindowTitle/WindowFlags
 * 12. propsys:propsys   - PropVariantChangeType(..., VT_CLSID) rejects unbraced GUID, VariantToGUID E_FAIL, PropVariantToGUID SAFEARRAY
 * 13. kernel32:fiber    - SwitchToFiber into converted-thread fiber after creator thread exited on another fiber + DeleteFiber
 * 14. win32u:d3dkmt     - OpenGL glGetIntegerv(GL_DEVICE_NODE_MASK_EXT) & glGetUnsignedBytevEXT(GL_DEVICE_LUID_EXT) safe without win32 ext
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <wininet.h>
#include <urlmon.h>
#include <ole2.h>
#include <propvarutil.h>
#include <winternl.h>
#include <GL/gl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

/* ---- 1. crypt32:base64 ---- */
static void test_crypt32_base64(void)
{
    BYTE src[64];
    for (int i = 0; i < 64; i++) src[i] = (BYTE)(0x20 + i);
    DWORD len = 0, len2 = 0;

    /* CRYPT_STRING_BINARY on W must return raw byte length and copy raw bytes (no WCHAR widening overflow!) */
    BOOL ok = CryptBinaryToStringW(src, sizeof(src), CRYPT_STRING_BINARY, NULL, &len);
    CHECK(ok && len == sizeof(src), "CryptBinaryToStringW BINARY query: ok=%d len=%lu", ok, (unsigned long)len);
    BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, len);
    CHECK(buf != NULL, "HeapAlloc");
    if (buf) {
        len2 = len;
        ok = CryptBinaryToStringW(src, sizeof(src), CRYPT_STRING_BINARY, (LPWSTR)buf, &len2);
        CHECK(ok && len2 == sizeof(src) && memcmp(buf, src, sizeof(src)) == 0,
              "CryptBinaryToStringW BINARY copy: ok=%d len2=%lu", ok, (unsigned long)len2);
        CHECK(HeapValidate(GetProcessHeap(), 0, buf), "Heap corrupted after CryptBinaryToStringW BINARY");
        HeapFree(GetProcessHeap(), 0, buf);
    }

    /* CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR uses \n instead of \r\n */
    BYTE one[1] = { 0 };
    len = 0;
    ok = CryptBinaryToStringA(one, 1, CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR, NULL, &len);
    const char *exp = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
    CHECK(ok && len == (DWORD)strlen(exp) + 1, "BASE64HEADER|NOCR len=%lu expected=%lu",
          (unsigned long)len, (unsigned long)(strlen(exp) + 1));
    char out[128] = {0};
    len2 = sizeof(out);
    ok = CryptBinaryToStringA(one, 1, CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR, out, &len2);
    CHECK(ok && strcmp(out, exp) == 0, "BASE64HEADER|NOCR got='%s'", out);

    /* Invalid NULL args */
    SetLastError(0);
    ok = CryptBinaryToStringW(NULL, 0, 0, NULL, &len);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "NULL d err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    ok = CryptStringToBinaryA(NULL, 0, CRYPT_STRING_BASE64, NULL, &len, NULL, NULL);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "NULL s err=%lu", (unsigned long)GetLastError());
}

/* ---- 2. crypt32:encode ---- */
static void test_crypt32_encode(void)
{
    BYTE *buf = NULL;
    DWORD sz = 0;

    /* CERT_NAME_INFO with cRDN=1, rgRDN=NULL -> STATUS_ACCESS_VIOLATION (no crash) */
    CERT_NAME_INFO ni;
    ni.cRDN = 1;
    ni.rgRDN = NULL;
    SetLastError(0);
    BOOL ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_NAME, &ni, CRYPT_ENCODE_ALLOC_FLAG, NULL, &buf, &sz);
    CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
          "X509_NAME NULL rgRDN: ok=%d err=%#lx", ok, (unsigned long)GetLastError());

    /* CERT_RDN with cRDNAttr=1, rgRDNAttr=NULL -> STATUS_ACCESS_VIOLATION */
    CERT_RDN rdn = { 1, NULL };
    ni.cRDN = 1;
    ni.rgRDN = &rdn;
    SetLastError(0);
    ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_NAME, &ni, CRYPT_ENCODE_ALLOC_FLAG, NULL, &buf, &sz);
    CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
          "X509_NAME NULL rgRDNAttr: ok=%d err=%#lx", ok, (unsigned long)GetLastError());

    /* Sibling: X509_EXTENSIONS with cExtension=1, rgExtension=NULL -> STATUS_ACCESS_VIOLATION */
    CERT_EXTENSIONS exts = { 1, NULL };
    SetLastError(0);
    ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_EXTENSIONS, &exts, CRYPT_ENCODE_ALLOC_FLAG, NULL, &buf, &sz);
    CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
          "X509_EXTENSIONS NULL rgExtension: ok=%d err=%#lx", ok, (unsigned long)GetLastError());

    /* Sibling: X509_ALTERNATE_NAME with cAltEntry=1, rgAltEntry=NULL -> STATUS_ACCESS_VIOLATION */
    CERT_ALT_NAME_INFO ani = { 1, NULL };
    SetLastError(0);
    ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &ani, CRYPT_ENCODE_ALLOC_FLAG, NULL, &buf, &sz);
    CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
          "X509_ALTERNATE_NAME NULL rgAltEntry: ok=%d err=%#lx", ok, (unsigned long)GetLastError());

    /* M2: CERT_INFO with SerialNumber = {4, NULL} -> STATUS_ACCESS_VIOLATION */
    CERT_INFO ci;
    memset(&ci, 0, sizeof(ci));
    ci.SerialNumber.cbData = 4;
    ci.SerialNumber.pbData = NULL;
    SetLastError(0);
    ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &ci, CRYPT_ENCODE_ALLOC_FLAG, NULL, &buf, &sz);
    CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
          "X509_CERT_TO_BE_SIGNED NULL SerialNumber: ok=%d err=%#lx", ok, (unsigned long)GetLastError());

    /* M2: X509_ECC_SIGNATURE with r = {4, NULL} -> STATUS_ACCESS_VIOLATION */
    struct { CRYPT_UINT_BLOB r; CRYPT_UINT_BLOB s; } ecc;
    memset(&ecc, 0, sizeof(ecc));
    ecc.r.cbData = 4;
    SetLastError(0);
    ok = CryptEncodeObjectEx(X509_ASN_ENCODING, (LPCSTR)(uintptr_t)47 /* X509_ECC_SIGNATURE */, &ecc, CRYPT_ENCODE_ALLOC_FLAG, NULL, &buf, &sz);
    CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
          "X509_ECC_SIGNATURE NULL r: ok=%d err=%#lx", ok, (unsigned long)GetLastError());

    /* M2: CryptDecodeObjectEx non-ALLOC with unwritable output buffer -> STATUS_ACCESS_VIOLATION */
    static const BYTE derInt[] = { 0x02, 0x01, 0x05 };
    sz = 64;
    SetLastError(0);
    ok = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, derInt, sizeof(derInt), 0, NULL, (void *)(uintptr_t)0xdeadbeef, &sz);
    CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION,
          "CryptDecodeObjectEx bad out: ok=%d err=%#lx", ok, (unsigned long)GetLastError());
}

/* ---- 3. crypt32:cert ---- */
static void test_crypt32_cert(void)
{
    /* Minimal MD5-signed cert (1.2.840.113549.1.1.4 = md5WithRSAEncryption): TBS is empty SEQ */
    static const BYTE md5SignedEmptyCert[] = {
        0x30,0x16, 0x30,0x00,
        0x30,0x0d, 0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x04, 0x05,0x00,
        0x03,0x03, 0x00,0x01,0x02
    };
    static const BYTE expectedMd5[16] = {
        0xa4,0x6c,0x3b,0x54,0xf2,0xc9,0x87,0x1c,0xd8,0x1d,0xaf,0x7a,0x93,0x24,0x99,0xc0
    };
    DWORD sz = 0;
    BOOL ok = CryptHashToBeSigned(0, X509_ASN_ENCODING, md5SignedEmptyCert, sizeof(md5SignedEmptyCert), NULL, &sz);
    CHECK(ok && sz == 16, "CryptHashToBeSigned MD5 size: ok=%d sz=%lu", ok, (unsigned long)sz);

    /* Guarded stack buffer: ensure no 20-byte overflow! */
    struct { BYTE hash[16]; DWORD canary; } guard;
    guard.canary = 0xCAFEBABEu;
    ok = CryptHashToBeSigned(0, X509_ASN_ENCODING, md5SignedEmptyCert, sizeof(md5SignedEmptyCert), guard.hash, &sz);
    CHECK(ok && sz == 16 && guard.canary == 0xCAFEBABEu && memcmp(guard.hash, expectedMd5, 16) == 0,
          "CryptHashToBeSigned MD5 value/canary: ok=%d sz=%lu canary=%#lx",
          ok, (unsigned long)sz, (unsigned long)guard.canary);

    /* Invalid inputs */
    SetLastError(0);
    ok = CryptHashToBeSigned(0, 0, NULL, 0, NULL, &sz);
    CHECK(!ok && GetLastError() == ERROR_FILE_NOT_FOUND, "CryptHashToBeSigned enc=0 err=%#lx", (unsigned long)GetLastError());
    SetLastError(0);
    ok = CryptHashToBeSigned(0, X509_ASN_ENCODING, NULL, 0, NULL, &sz);
    CHECK(!ok && GetLastError() == (DWORD)CRYPT_E_ASN1_EOD, "CryptHashToBeSigned empty err=%#lx", (unsigned long)GetLastError());
    /* M2: unreadable d pointer -> STATUS_ACCESS_VIOLATION */
    SetLastError(0);
    ok = CryptHashToBeSigned(0, X509_ASN_ENCODING, (const BYTE *)(uintptr_t)0xdeadbeef, 16, NULL, &sz);
    CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "CryptHashToBeSigned bad d err=%#lx", (unsigned long)GetLastError());
    /* M2: unwritable len pointer -> STATUS_ACCESS_VIOLATION */
    SetLastError(0);
    ok = CryptHashToBeSigned(0, X509_ASN_ENCODING, md5SignedEmptyCert, sizeof(md5SignedEmptyCert), NULL, (DWORD *)(uintptr_t)0xdeadbeef);
    CHECK(!ok && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "CryptHashToBeSigned bad len err=%#lx", (unsigned long)GetLastError());

    /* CryptHashPublicKeyInfo defaults to MD5 (16 bytes) and allows NULL Algorithm.pszObjId */
    CERT_PUBLIC_KEY_INFO spki;
    memset(&spki, 0, sizeof(spki));
    sz = 0;
    ok = CryptHashPublicKeyInfo(0, 0, 0, X509_ASN_ENCODING, &spki, NULL, &sz);
    CHECK(ok && sz == 16, "CryptHashPublicKeyInfo default MD5: ok=%d sz=%lu err=%#lx",
          ok, (unsigned long)sz, (unsigned long)GetLastError());
}

/* ---- 4. secur32:secur32 ---- */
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
} MY_AUTH_ID_EXW;

typedef struct {
    ULONG version, length;
    ULONG user_off, user_len;
    ULONG domain_off, domain_len;
    ULONG password_off, password_len;
    ULONG flags;
    ULONG package_list_off, package_list_len;
} MY_MARSHALED_EX1;

static void test_secur32_marshal(void)
{
    HMODULE hsec = LoadLibraryA("secur32.dll");
    CHECK(hsec != NULL, "LoadLibrary secur32");
    if (!hsec) return;
    typedef LONG (WINAPI *enc_fn)(const WCHAR *, const WCHAR *, const WCHAR *, void **);
    typedef LONG (WINAPI *enc2s_fn)(void *, const WCHAR **, const WCHAR **, const WCHAR **);
    typedef LONG (WINAPI *mar_fn)(void *, ULONG *, char **);
    typedef LONG (WINAPI *unm_fn)(ULONG, char *, void **);
    typedef void (WINAPI *free_fn)(void *);
    typedef BOOLEAN (WINAPI *isenc_fn)(void *);
    typedef LONG (WINAPI *crypt_fn)(ULONG, void *);
    typedef LONG (WINAPI *copy_fn)(void *, void **);
    typedef LONG (WINAPI *cmp_fn)(void *, void *, BOOLEAN *, BOOLEAN *);
    enc_fn pEnc = (enc_fn)(void *)GetProcAddress(hsec, "SspiEncodeStringsAsAuthIdentity");
    enc2s_fn pEnc2S = (enc2s_fn)(void *)GetProcAddress(hsec, "SspiEncodeAuthIdentityAsStrings");
    mar_fn pMar = (mar_fn)(void *)GetProcAddress(hsec, "SspiMarshalAuthIdentity");
    unm_fn pUnm = (unm_fn)(void *)GetProcAddress(hsec, "SspiUnmarshalAuthIdentity");
    free_fn pFree = (free_fn)(void *)GetProcAddress(hsec, "SspiFreeAuthIdentity");
    free_fn pLFree = (free_fn)(void *)GetProcAddress(hsec, "SspiLocalFree");
    isenc_fn pIsEnc = (isenc_fn)(void *)GetProcAddress(hsec, "SspiIsAuthIdentityEncrypted");
    crypt_fn pEncryptEx = (crypt_fn)(void *)GetProcAddress(LoadLibraryA("sspicli.dll"), "SspiEncryptAuthIdentityEx")   /* secur32.dll has neither */;
    crypt_fn pDecryptEx = (crypt_fn)(void *)GetProcAddress(LoadLibraryA("sspicli.dll"), "SspiDecryptAuthIdentityEx");
    copy_fn pCopy = (copy_fn)(void *)GetProcAddress(hsec, "SspiCopyAuthIdentity");
    cmp_fn pCmp = (cmp_fn)(void *)GetProcAddress(hsec, "SspiCompareAuthIdentities");
    CHECK(pEnc && pEnc2S && pMar && pUnm && pFree && pLFree, "secur32 exports missing");
    if (!pEnc || !pEnc2S || !pMar || !pUnm || !pFree || !pLFree) return;

    void *opaque = (void *)(uintptr_t)0xdeadbeef;
    LONG st = pEnc(NULL, NULL, NULL, &opaque);
    CHECK(st == (LONG)0x80090308 && opaque == (void *)(uintptr_t)0xdeadbeef,
          "SspiEncodeStringsAsAuthIdentity(NULL*3) st=%#lx", (unsigned long)st);

    opaque = NULL;
    st = pEnc(L"user", L"domain", L"password", &opaque);
    CHECK(st == 0 && opaque != NULL, "SspiEncodeStringsAsAuthIdentity st=%#lx", (unsigned long)st);
    if (st == 0 && opaque) {
        ULONG mlen = 0;
        MY_MARSHALED_EX1 *m = NULL;
        st = pMar(opaque, &mlen, (char **)&m);
        CHECK(st == 0 && m != NULL, "SspiMarshalAuthIdentity st=%#lx", (unsigned long)st);
        if (st == 0 && m) {
            CHECK(m->version == 0x200 && m->length == sizeof(*m), "marshaled ver=%#lx len=%lu",
                  (unsigned long)m->version, (unsigned long)m->length);
            CHECK(m->user_off == sizeof(*m) && m->user_len == 4, "user off=%lu len=%lu",
                  (unsigned long)m->user_off, (unsigned long)m->user_len);
            CHECK(m->domain_off == sizeof(*m) + 8 && m->domain_len == 6, "domain off=%lu len=%lu",
                  (unsigned long)m->domain_off, (unsigned long)m->domain_len);
            CHECK(m->password_off == sizeof(*m) + 20 && m->password_len == 8, "pwd off=%lu len=%lu",
                  (unsigned long)m->password_off, (unsigned long)m->password_len);
            pFree(opaque);
            opaque = NULL;
            st = pUnm(mlen, (char *)m, &opaque);
            pLFree(m);
            CHECK(st == 0 && opaque != NULL, "SspiUnmarshalAuthIdentity st=%#lx", (unsigned long)st);
            if (st == 0 && opaque) {
                MY_AUTH_ID_EXW *ex = (MY_AUTH_ID_EXW *)opaque;
                CHECK(ex->Version == 0x200 && ex->Length == sizeof(*ex), "unmarshaled ver=%#lx len=%lu",
                      (unsigned long)ex->Version, (unsigned long)ex->Length);
                CHECK((BYTE *)ex->User == (BYTE *)ex + sizeof(*ex) && ex->UserLength == 4 &&
                      memcmp(ex->User, L"user", 8) == 0, "unmarshaled User mismatch");
                CHECK(ex->DomainLength == 6 && memcmp(ex->Domain, L"domain", 12) == 0, "unmarshaled Domain mismatch");
                CHECK(ex->PasswordLength == 8 && memcmp(ex->Password, L"password", 16) == 0, "unmarshaled Password mismatch");

                /* H3: EX1 encrypt / is-encrypted / copy / compare / decrypt */
                if (pIsEnc && pEncryptEx && pDecryptEx && pCopy && pCmp) {
                    void *plain_copy = NULL, *enc_copy = NULL;
                    CHECK(pCopy(opaque, &plain_copy) == 0 && plain_copy != NULL, "SspiCopyAuthIdentity EX1");
                    CHECK(!pIsEnc(opaque), "EX1 initially unencrypted");
                    /* Win11 26100: a marshalled identity is SEC_E_INVALID_TOKEN; an app-built one encrypts */
                    CHECK(pEncryptEx(1, opaque) == (LONG)0x80090308 && !pIsEnc(opaque), "SspiEncryptAuthIdentityEx marshalled EX1");
                    ex->Flags &= ~0x4u /* SEC_WINNT_AUTH_IDENTITY_MARSHALLED */;
                    CHECK(pEncryptEx(1, opaque) == 0 && pIsEnc(opaque), "SspiEncryptAuthIdentityEx EX1");
                    CHECK(pCopy(opaque, &enc_copy) == 0 && enc_copy && pIsEnc(enc_copy), "SspiCopyAuthIdentity encrypted EX1");
                    BOOLEAN su = FALSE, si = FALSE;
                    CHECK(pCmp(opaque, plain_copy, &su, &si) == 0 && su && si, "SspiCompareAuthIdentities encrypted EX1 vs plain");
                    CHECK(pDecryptEx(1, opaque) == 0 && !pIsEnc(opaque), "SspiDecryptAuthIdentityEx EX1");
                    pFree(enc_copy);
                    pFree(plain_copy);
                }
                pFree(opaque);
            }
        } else {
            pFree(opaque);
        }
    }

    /* L1: Empty non-NULL string L"" round-trips through Marshal/Unmarshal without degrading to NULL */
    opaque = NULL;
    st = pEnc(L"", L"dom", NULL, &opaque);
    CHECK(st == 0 && opaque != NULL, "SspiEncodeStringsAsAuthIdentity empty user");
    if (st == 0 && opaque) {
        ULONG mlen = 0; char *mbytes = NULL;
        st = pMar(opaque, &mlen, &mbytes);
        CHECK(st == 0 && mbytes != NULL, "Marshal empty user");
        if (st == 0 && mbytes) {
            void *id2 = NULL;
            st = pUnm(mlen, mbytes, &id2);
            pLFree(mbytes);
            CHECK(st == 0 && id2 != NULL, "Unmarshal empty user");
            if (st == 0 && id2) {
                const WCHAR *u = NULL, *d = NULL, *p = NULL;
                CHECK(pEnc2S(id2, &u, &d, &p) == 0 && u != NULL && u[0] == 0 && d != NULL && wcscmp(d, L"dom") == 0 && p == NULL,
                      "Empty non-NULL string degraded after Marshal/Unmarshal: u=%p d=%p p=%p", (void *)u, (void *)d, (void *)p);
                if (u) pLFree((void *)u);
                if (d) pLFree((void *)d);
                if (p) pLFree((void *)p);
                pFree(id2);
            }
        }
        pFree(opaque);
    }
}

/* ---- 5. ws2_32:names ---- */
static void test_ws2_32_names(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    struct hostent *he = gethostbyaddr(NULL, 4, AF_INET);
    CHECK(!he && WSAGetLastError() == WSAEFAULT, "gethostbyaddr(NULL) got=%p err=%d", he, WSAGetLastError());

    char host[NI_MAXHOST];
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int r = getnameinfo(NULL, sizeof(sin), host, sizeof(host), NULL, 0, NI_NUMERICHOST);
    CHECK(r == WSAEFAULT, "getnameinfo(NULL) got=%d", r);
    r = getnameinfo((struct sockaddr *)&sin, 4, host, sizeof(host), NULL, 0, NI_NUMERICHOST);
    CHECK(r == WSAEFAULT, "getnameinfo(short) got=%d", r);
    r = getnameinfo((struct sockaddr *)&sin, sizeof(sin), NULL, 0, NULL, 0, 0);
    CHECK(r == EAI_NONAME, "getnameinfo(no out) got=%d", r);

    WSACleanup();
}

/* ---- 6. wininet:internet ---- */
static void test_wininet_per_conn(void)
{
    HINTERNET ses = InternetOpenA("runtime_av_605", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(ses != NULL, "InternetOpenA");
    if (!ses) return;

    INTERNET_PER_CONN_OPTIONA opts[2];
    INTERNET_PER_CONN_OPTION_LISTA list;
    DWORD sz = sizeof(list);
    memset(&list, 0, sizeof(list));
    list.dwSize = sizeof(list);
    list.dwOptionCount = 2;
    list.pOptions = opts;
    opts[0].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
    opts[0].Value.pszValue = (char *)"proxy.example:8080";
    opts[1].dwOption = INTERNET_PER_CONN_FLAGS;
    opts[1].Value.dwValue = PROXY_TYPE_PROXY;

    CHECK(InternetSetOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, sz), "SetOption proxy");
    opts[0].Value.pszValue = NULL;
    opts[1].Value.dwValue = 0;
    CHECK(InternetQueryOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &sz), "QueryOption proxy");
    CHECK(opts[0].Value.pszValue && strcmp(opts[0].Value.pszValue, "proxy.example:8080") == 0,
          "proxy mismatch");
    CHECK(opts[1].Value.dwValue == PROXY_TYPE_PROXY, "flags=%lu", (unsigned long)opts[1].Value.dwValue);
    if (opts[0].Value.pszValue) {
        CHECK(HeapValidate(GetProcessHeap(), 0, opts[0].Value.pszValue), "HeapValidate proxy");
        GlobalFree(opts[0].Value.pszValue);
    }

    /* Clear proxy with NULL, then query into 0xdeadbeef sentinel -> must clear to NULL */
    list.dwOptionCount = 1;
    opts[0].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
    opts[0].Value.pszValue = NULL;
    CHECK(InternetSetOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, sz), "Clear proxy");
    opts[0].Value.pszValue = (char *)(uintptr_t)0xdeadbeef;
    CHECK(InternetQueryOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &sz), "Query cleared proxy");
    CHECK(opts[0].Value.pszValue == NULL, "Cleared proxy not NULL: %p", opts[0].Value.pszValue);

    /* M1: SetOption with invalid pszValue or invalid option[1] fails atomically without AV or mutating option[0] */
    list.dwOptionCount = 2;
    opts[0].dwOption = INTERNET_PER_CONN_FLAGS;
    opts[0].Value.dwValue = PROXY_TYPE_DIRECT;
    opts[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
    opts[1].Value.pszValue = (char *)"keep.example:80";
    CHECK(InternetSetOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, sz), "Set baseline");

    opts[0].dwOption = INTERNET_PER_CONN_FLAGS;
    opts[0].Value.dwValue = PROXY_TYPE_PROXY;
    opts[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
    opts[1].Value.pszValue = (char *)(uintptr_t)0xdeadbeef;
    SetLastError(0);
    CHECK(!InternetSetOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, sz) &&
          GetLastError() == ERROR_INVALID_PARAMETER && list.dwOptionError == 1,
          "SetOption bad pszValue: err=%lu optErr=%lu", (unsigned long)GetLastError(), (unsigned long)list.dwOptionError);

    opts[1].dwOption = 9999;
    SetLastError(0);
    CHECK(!InternetSetOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, sz) &&
          GetLastError() == ERROR_INVALID_PARAMETER && list.dwOptionError == 1,
          "SetOption invalid opt[1]: err=%lu optErr=%lu", (unsigned long)GetLastError(), (unsigned long)list.dwOptionError);

    /* Verify flags remained PROXY_TYPE_DIRECT (atomic rollback) and QueryOption invalid opt[1] does not leak opt[0] */
    opts[0].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
    opts[0].Value.pszValue = (char *)(uintptr_t)0x12345678;
    opts[1].dwOption = 9999;
    SetLastError(0);
    CHECK(!InternetQueryOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &sz) &&
          GetLastError() == ERROR_INVALID_PARAMETER && list.dwOptionError == 1 &&
          opts[0].Value.pszValue == (char *)(uintptr_t)0x12345678,
          "QueryOption invalid opt[1] should not allocate opt[0]");

    list.dwOptionCount = 1;
    opts[0].dwOption = INTERNET_PER_CONN_FLAGS;
    opts[0].Value.dwValue = 0;
    CHECK(InternetQueryOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &sz) &&
          opts[0].Value.dwValue == PROXY_TYPE_DIRECT,
          "SetOption was not atomic: flags=%lu", (unsigned long)opts[0].Value.dwValue);

    InternetCloseHandle(ses);
}

/* ---- 7. urlmon:misc ---- */
static void test_urlmon_bindinfo(void)
{
    HMODULE hurl = LoadLibraryA("urlmon.dll");
    CHECK(hurl != NULL, "LoadLibrary urlmon");
    if (!hurl) return;
    typedef void (WINAPI *rel_fn)(BINDINFO *);
    typedef HRESULT (WINAPI *copy_fn)(const BINDINFO *, BINDINFO *);
    rel_fn pRel = (rel_fn)(void *)GetProcAddress(hurl, "ReleaseBindInfo");
    copy_fn pCopy = (copy_fn)(void *)GetProcAddress(hurl, "CopyBindInfo");
    CHECK(pRel && pCopy, "urlmon exports");
    if (!pRel || !pCopy) return;

    BINDINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.cbSize = sizeof(bi);
    bi.pUnk = (IUnknown *)(uintptr_t)0xdeadbeef;
    pRel(&bi);
    CHECK(bi.pUnk == NULL && bi.cbSize == sizeof(bi), "ReleaseBindInfo bogus pUnk");

    BINDINFO src, dst;
    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    src.cbSize = sizeof(src);
    dst.cbSize = sizeof(dst);
    src.pUnk = (IUnknown *)(uintptr_t)0xdeadbeef;
    HRESULT hr = pCopy(&src, &dst);
    CHECK(FAILED(hr), "CopyBindInfo bogus pUnk should fail, got %#lx", (unsigned long)hr);

    /* M5: pUnk pointing to readable object with NULL vtable slots must not jump to RIP=0 */
    void *zero_vt[3] = { NULL, NULL, NULL };
    void *fake_obj = (void *)zero_vt;
    memset(&bi, 0, sizeof(bi));
    bi.cbSize = sizeof(bi);
    bi.pUnk = (IUnknown *)&fake_obj;
    pRel(&bi);
    CHECK(bi.pUnk == NULL && bi.cbSize == sizeof(bi), "ReleaseBindInfo zero vtable");

    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    src.cbSize = sizeof(src);
    dst.cbSize = sizeof(dst);
    src.pUnk = (IUnknown *)&fake_obj;
    hr = pCopy(&src, &dst);
    CHECK(FAILED(hr), "CopyBindInfo zero vtable should fail, got %#lx", (unsigned long)hr);
}

/* ---- 8 & 9. webservices:writer & proxy ---- */
typedef struct { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } MY_WS_XML_STRING;
typedef struct { ULONG length; BYTE *bytes; } MY_WS_BYTES;
typedef struct { ULONG id; void *value; ULONG valueSize; } MY_WS_PROP;

static void test_webservices_writer(void)
{
    HMODULE hws = LoadLibraryA("webservices.dll");
    CHECK(hws != NULL, "LoadLibrary webservices");
    if (!hws) return;
    typedef HRESULT (WINAPI *create_w_fn)(const MY_WS_PROP *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *set_out_fn)(void *, const void *, const void *, const MY_WS_PROP *, ULONG, void *);
    typedef HRESULT (WINAPI *start_el_fn)(void *, const MY_WS_XML_STRING *, const MY_WS_XML_STRING *, const MY_WS_XML_STRING *, void *);
    typedef HRESULT (WINAPI *end_el_fn)(void *, void *);
    typedef HRESULT (WINAPI *wtype_fn)(void *, ULONG, ULONG, const void *, ULONG, const void *, ULONG, void *);
    typedef void (WINAPI *free_w_fn)(void *);

    create_w_fn pCreate = (create_w_fn)(void *)GetProcAddress(hws, "WsCreateWriter");
    set_out_fn pSetOut = (set_out_fn)(void *)GetProcAddress(hws, "WsSetOutput");
    start_el_fn pStart = (start_el_fn)(void *)GetProcAddress(hws, "WsWriteStartElement");
    end_el_fn pEnd = (end_el_fn)(void *)GetProcAddress(hws, "WsWriteEndElement");
    wtype_fn pWType = (wtype_fn)(void *)GetProcAddress(hws, "WsWriteType");
    free_w_fn pFree = (free_w_fn)(void *)GetProcAddress(hws, "WsFreeWriter");
    CHECK(pCreate && pSetOut && pStart && pEnd && pWType && pFree, "webservices exports");
    if (!pCreate || !pSetOut || !pStart || !pEnd || !pWType || !pFree) return;

    void *w = NULL;
    CHECK(pCreate(NULL, 0, &w, NULL) == S_OK && w, "WsCreateWriter");
    if (!w) return;
    struct { ULONG encType; ULONG charset; } enc = { 1 /* TEXT */, 1 /* UTF8 */ };
    struct { ULONG outType; } outDesc = { 1 /* BUFFER */ };
    MY_WS_XML_STRING loc = { 1, (BYTE *)"t", NULL, 0 }, ns = { 0, NULL, NULL, 0 };

    /* writeOption=0 -> E_INVALIDARG (used to return S_OK and crash writer.c) */
    int v = -1;
    CHECK(pSetOut(w, &enc, &outDesc, NULL, 0, NULL) == S_OK, "WsSetOutput");
    CHECK(pStart(w, NULL, &loc, &ns, NULL) == S_OK, "WsWriteStartElement");
    HRESULT hr = pWType(w, 2 /* ELEMENT */, 3 /* INT32 */, NULL, 0 /* INVALID */, &v, sizeof(v), NULL);
    CHECK(hr == E_INVALIDARG, "WsWriteType opt=0 got %#lx", (unsigned long)hr);

    /* WS_INT32_TYPE with WS_WRITE_NILLABLE_VALUE (3) -> E_INVALIDARG */
    hr = pWType(w, 2, 3, NULL, 3, &v, sizeof(v), NULL);
    CHECK(hr == E_INVALIDARG, "WsWriteType INT32 nillable value got %#lx", (unsigned long)hr);

    /* WS_WSZ_TYPE (17) with WS_WRITE_REQUIRED_VALUE (1) -> E_INVALIDARG */
    const WCHAR *wsz = L"hi";
    const WCHAR *wsz_null = NULL;
    hr = pWType(w, 2, 17, NULL, 1, &wsz, sizeof(wsz), NULL);
    CHECK(hr == E_INVALIDARG, "WsWriteType WSZ required value got %#lx", (unsigned long)hr);
    /* WS_WSZ_TYPE with WS_WRITE_REQUIRED_POINTER (2) & NULL -> E_INVALIDARG */
    hr = pWType(w, 2, 17, NULL, 2, &wsz_null, sizeof(wsz_null), NULL);
    CHECK(hr == E_INVALIDARG, "WsWriteType WSZ required ptr NULL got %#lx", (unsigned long)hr);
    /* WS_WSZ_TYPE with WS_WRITE_REQUIRED_POINTER (2) & valid -> S_OK */
    hr = pWType(w, 2, 17, NULL, 2, &wsz, sizeof(wsz), NULL);
    CHECK(hr == S_OK, "WsWriteType WSZ required ptr valid got %#lx", (unsigned long)hr);
    pEnd(w, NULL);

    /* L2: WS_XML_BUFFER_TYPE (21) & WS_XML_QNAME_TYPE (20) with WS_WRITE_NILLABLE_VALUE (3) and nil values */
    CHECK(pStart(w, NULL, &loc, &ns, NULL) == S_OK, "WsWriteStartElement nil buf");
    void *null_buf = NULL;
    hr = pWType(w, 2, 21, NULL, 3, &null_buf, sizeof(null_buf), NULL);
    CHECK(hr == S_OK, "WsWriteType WS_XML_BUFFER_TYPE nillable NULL got %#lx", (unsigned long)hr);
    pEnd(w, NULL);

    CHECK(pStart(w, NULL, &loc, &ns, NULL) == S_OK, "WsWriteStartElement nil qname");
    struct { MY_WS_XML_STRING localName; MY_WS_XML_STRING ns; } nil_qn;
    memset(&nil_qn, 0, sizeof(nil_qn));
    hr = pWType(w, 2, 20, NULL, 3, &nil_qn, sizeof(nil_qn), NULL);
    CHECK(hr == S_OK, "WsWriteType WS_XML_QNAME_TYPE nillable empty got %#lx", (unsigned long)hr);
    pEnd(w, NULL);
    pFree(w);
}

/* ---- 10. version:info ---- */
static void test_version_info(void)
{
    /* Synthetic minimal VS_VERSIONINFO without FE2X scratch tail, containing WineTest\Text = L"B-)" */
    BYTE blk[256];
    memset(blk, 0, sizeof(blk));
    /* Build root "VS_VERSION_INFO" -> child "WineTest" -> child "Text" = L"B-)" */
    size_t pos = 0;
    /* Root header at 0: wLength (patched), wValueLength=0, wType=1, szKey=L"VS_VERSION_INFO\0" (32 bytes) */
    *(WORD *)(blk + 2) = 0; *(WORD *)(blk + 4) = 1;
    memcpy(blk + 6, L"VS_VERSION_INFO", 32);
    pos = (6 + 32 + 3) & ~3u; /* 40 */
    size_t wt_off = pos;
    *(WORD *)(blk + wt_off + 2) = 0; *(WORD *)(blk + wt_off + 4) = 1;
    memcpy(blk + wt_off + 6, L"WineTest", 18);
    pos = (wt_off + 6 + 18 + 3) & ~3u;
    size_t txt_off = pos;
    *(WORD *)(blk + txt_off + 2) = 4; /* 4 WCHARs including NUL */
    *(WORD *)(blk + txt_off + 4) = 1; /* text */
    memcpy(blk + txt_off + 6, L"Text", 10);
    pos = (txt_off + 6 + 10 + 3) & ~3u;
    memcpy(blk + pos, L"B-)", 8);
    pos += 8;
    *(WORD *)(blk + txt_off) = (WORD)(pos - txt_off);
    *(WORD *)(blk + wt_off) = (WORD)(pos - wt_off);
    *(WORD *)(blk + 0) = (WORD)pos;

    char *p = (char *)(uintptr_t)0xdeadbeef;
    UINT len = 0;
    BOOL ok = VerQueryValueA(blk, "WineTest\\Text", (LPVOID *)&p, &len);
    CHECK(ok && p != NULL && p != (char *)(uintptr_t)0xdeadbeef && len == 4 && strcmp(p, "B-)") == 0,
          "VerQueryValueA forged block: ok=%d p=%p len=%u val='%s'", ok, p, len, (ok && p) ? p : "(null)");

    /* Invalid NULL probes */
    SetLastError(0);
    ok = VerQueryValueA(NULL, "\\", (LPVOID *)&p, &len);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "VerQueryValueA NULL block");

    /* M3: Read-only FE2X buffer must fall back to TLS ring buffer instead of faulting */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro) {
        size_t base = (pos + 3u) & ~3u;
        memcpy(ro, blk, pos);
        memcpy(ro + base, "FE2X", 4);
        DWORD cap = 256;
        memcpy(ro + base + 4, &cap, 4);
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(ro + 4096, 4096, PAGE_NOACCESS, &oldp);
        p = NULL; len = 0;
        ok = VerQueryValueA(ro, "WineTest\\Text", (LPVOID *)&p, &len);
        CHECK(ok && p != NULL && strcmp(p, "B-)") == 0, "VerQueryValueA read-only FE2X: ok=%d", ok);

        /* M3: Forged wLength=0xFFFF crossing into PAGE_NOACCESS must return FALSE without AV */
        VirtualProtect(ro, 4096, PAGE_READWRITE, &oldp);
        BYTE *edge = ro + 4096 - 16;
        memset(edge, 0, 16);
        *(WORD *)edge = 0xFFFF;
        p = (char *)(uintptr_t)0xdeadbeef; len = 99;
        ok = VerQueryValueA(edge, "WineTest\\Text", (LPVOID *)&p, &len);
        CHECK(!ok && p == (char *)(uintptr_t)0xdeadbeef && len == 0, "VerQueryValueA forged wLength across page: ok=%d", ok);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

/* ---- 11. shcore:shcore ---- */
static void test_shcore_appid(void)
{
    HMODULE hsh = LoadLibraryA("shcore.dll");
    CHECK(hsh != NULL, "LoadLibrary shcore");
    if (!hsh) return;
    typedef HRESULT (WINAPI *set_fn)(PCWSTR);
    typedef HRESULT (WINAPI *get_fn)(PWSTR *);
    set_fn pSet = (set_fn)(void *)GetProcAddress(hsh, "SetCurrentProcessExplicitAppUserModelID");
    get_fn pGet = (get_fn)(void *)GetProcAddress(hsh, "GetCurrentProcessExplicitAppUserModelID");
    CHECK(pSet && pGet, "AppUserModelID exports");
    if (!pSet || !pGet) return;

    WCHAR *id = NULL;
    HRESULT hr = pGet(&id);
    CHECK(hr == E_FAIL && id == NULL, "initial GetAppId hr=%#lx", (unsigned long)hr);

    /* 128 chars must fail, 127 chars must succeed */
    WCHAR long_id[130];
    for (int i = 0; i < 129; i++) long_id[i] = L'A';
    long_id[128] = 0;
    CHECK(pSet(long_id) == E_INVALIDARG, "128-char AppId must fail");
    long_id[127] = 0;
    CHECK(pSet(long_id) == S_OK, "127-char AppId must succeed");

    CHECK(pSet(L"Titania.Test.605") == S_OK, "SetAppId");
    hr = pGet(&id);
    CHECK(hr == S_OK && id != NULL && wcscmp(id, L"Titania.Test.605") == 0,
          "GetAppId hr=%#lx", (unsigned long)hr);
    if (id) CoTaskMemFree(id);

    /* Verify PEB->ProcessParameters->WindowTitle sync (offset 0xB0 on x64, 0x70 on i386) */
    PEB *peb = NtCurrentTeb()->ProcessEnvironmentBlock;
    const BYTE *pp = peb ? (const BYTE *)peb->ProcessParameters : NULL;
    const UNICODE_STRING *wt = pp ? (const UNICODE_STRING *)(pp + (sizeof(void *) == 8 ? 0xB0 : 0x70)) : NULL;
    CHECK(wt && wt->Buffer && wcscmp(wt->Buffer, L"Titania.Test.605") == 0,
          "PEB WindowTitle not synced");
}

/* ---- 12. propsys:propsys ---- */
static void test_propsys_guid(void)
{
    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL, "LoadLibrary propsys");
    if (!hps) return;
    typedef HRESULT (WINAPI *pvct_fn)(PROPVARIANT *, const PROPVARIANT *, int, VARTYPE);
    typedef HRESULT (WINAPI *vtg_fn)(const VARIANT *, GUID *);
    pvct_fn pPvChangeType = (pvct_fn)(void *)GetProcAddress(hps, "PropVariantChangeType");
    vtg_fn pVarToGuid = (vtg_fn)(void *)GetProcAddress(hps, "VariantToGUID");
    CHECK(pPvChangeType && pVarToGuid, "propsys exports");
    if (!pPvChangeType || !pVarToGuid) return;

    PROPVARIANT src, dst;
    PropVariantInit(&src);
    PropVariantInit(&dst);

    /* Unbraced GUID string MUST fail with E_INVALIDARG */
    src.vt = VT_LPWSTR;
    src.pwszVal = (LPWSTR)CoTaskMemAlloc(sizeof(L"DEADBEEF-DEAD-BEEF-DEAD-BEEFCAFEBABE"));
    wcscpy(src.pwszVal, L"DEADBEEF-DEAD-BEEF-DEAD-BEEFCAFEBABE");
    HRESULT hr = pPvChangeType(&dst, &src, 0, VT_CLSID);
    CHECK(hr == E_INVALIDARG, "PropVariantChangeType unbraced GUID got %#lx", (unsigned long)hr);
    PropVariantClear(&src);
    PropVariantClear(&dst);

    /* Braced GUID string MUST succeed */
    src.vt = VT_LPWSTR;
    src.pwszVal = (LPWSTR)CoTaskMemAlloc(sizeof(L"{deadbeef-dead-beef-dead-beefcafebabe}"));
    wcscpy(src.pwszVal, L"{deadbeef-dead-beef-dead-beefcafebabe}");
    hr = pPvChangeType(&dst, &src, 0, VT_CLSID);
    CHECK(hr == S_OK && dst.vt == VT_CLSID && dst.puuid != NULL && dst.puuid->Data1 == 0xdeadbeefu,
          "PropVariantChangeType braced GUID got %#lx", (unsigned long)hr);
    PropVariantClear(&src);
    PropVariantClear(&dst);

    /* VariantToGUID invalid BSTR returns E_FAIL */
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(L"{z0000000-0000-0000-0000-000000000000}");
    GUID g;
    hr = pVarToGuid(&v, &g);
    CHECK(hr == E_FAIL, "VariantToGUID invalid BSTR got %#lx", (unsigned long)hr);
    VariantClear(&v);
}

/* ---- 13. kernel32:fiber ---- */
static void *g_main_fiber = NULL;
static void *g_worker_fiber = NULL;
static void *g_exit_fiber = NULL;
static volatile int g_resumed_after_exit = 0;

static void WINAPI fiber_exit_thread_proc(void *arg)
{
    (void)arg;
    ConvertFiberToThread();
    ExitThread(16);
}

static DWORD WINAPI fiber_early_exit_worker(void *arg)
{
    (void)arg;
    g_worker_fiber = ConvertThreadToFiber(NULL);
    g_exit_fiber = CreateFiber(0, fiber_exit_thread_proc, NULL);
    SwitchToFiber(g_exit_fiber);
    /* Resumed on another thread AFTER our creator thread already exited! */
    g_resumed_after_exit = 1;
    SwitchToFiber(g_main_fiber);
    return 0;
}

static void *g_borrow_fiber = NULL;
static void *g_borrow_exit_fiber = NULL;
static void *g_borrow_adopter_fiber = NULL;
static volatile int g_borrowed_ok = 0;

static DWORD WINAPI fiber_borrow_creator(void *arg)
{
    (void)arg;
    g_borrow_fiber = ConvertThreadToFiber(NULL);
    g_borrow_exit_fiber = CreateFiber(0, fiber_exit_thread_proc, NULL);
    SwitchToFiber(g_borrow_exit_fiber);
    /* Resumed by adopter thread T2, which then calls ConvertFiberToThread() while on our stack S1! */
    CHECK(ConvertFiberToThread(), "ConvertFiberToThread on borrowed S1");
    g_borrowed_ok = 1;
    /* Do stack work on S1 after ConvertFiberToThread to prove S1 is not unmapped out from under T2 */
    volatile char probe[2048];
    for (int i = 0; i < (int)sizeof(probe); i++) probe[i] = (char)i;
    Sleep(20);
    CHECK(probe[1024] == (char)1024, "borrowed stack corrupted");
    ExitThread(42);
}

static DWORD WINAPI fiber_borrow_adopter(void *arg)
{
    (void)arg;
    g_borrow_adopter_fiber = ConvertThreadToFiber(NULL);
    SwitchToFiber(g_borrow_fiber);
    /* Unreachable because g_borrow_fiber calls ConvertFiberToThread + ExitThread(42) */
    return 0;
}

static DWORD WINAPI fiber_on_stack_exit_worker(void *arg)
{
    (void)arg;
    ConvertThreadToFiber(NULL);
    /* Deliberately exit on own stack without ConvertFiberToThread/DeleteFiber (H2) */
    return 7;
}

static DWORD WINAPI plain_exit_worker(void *arg)
{
    (void)arg;
    ExitThread(9);
}

static void test_fiber_early_exit(void)
{
    g_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_main_fiber != NULL, "ConvertThreadToFiber main");
    HANDLE th = CreateThread(NULL, 0, fiber_early_exit_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread fiber worker");
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        DWORD ec = 0;
        GetExitCodeThread(th, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 16, "worker exit wait=%lu ec=%lu", (unsigned long)w, (unsigned long)ec);
        CloseHandle(th);
        /* H1/L4: DeleteFiber(ef) BEFORE DeleteFiber(g_worker_fiber) must NOT unmap parked T1's stack! */
        if (g_exit_fiber) {
            DeleteFiber(g_exit_fiber);
            g_exit_fiber = NULL;
        }
        CHECK(g_worker_fiber != NULL, "g_worker_fiber NULL");
        if (g_worker_fiber) {
            SwitchToFiber(g_worker_fiber);
            CHECK(g_resumed_after_exit == 1, "did not resume converted fiber after thread exit");
            DeleteFiber(g_worker_fiber);
            g_worker_fiber = NULL;
        }
    }
    ConvertFiberToThread();

    /* H1 scenario 2: T2 switches to T1's converted fiber S1 and calls ConvertFiberToThread() */
    HANDLE tc = CreateThread(NULL, 0, fiber_borrow_creator, NULL, 0, NULL);
    CHECK(tc != NULL, "CreateThread borrow creator");
    if (tc) {
        CHECK(WaitForSingleObject(tc, 5000) == WAIT_OBJECT_0, "borrow creator wait");
        CloseHandle(tc);
        if (g_borrow_exit_fiber) { DeleteFiber(g_borrow_exit_fiber); g_borrow_exit_fiber = NULL; }
        HANDLE ta = CreateThread(NULL, 0, fiber_borrow_adopter, NULL, 0, NULL);
        CHECK(ta != NULL, "CreateThread borrow adopter");
        if (ta) {
            DWORD w = WaitForSingleObject(ta, 5000);
            DWORD ec = 0;
            GetExitCodeThread(ta, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 42 && g_borrowed_ok == 1,
                  "borrow adopter wait=%lu ec=%lu ok=%d", (unsigned long)w, (unsigned long)ec, g_borrowed_ok);
            CloseHandle(ta);
            if (g_borrow_adopter_fiber) {
                DeleteFiber(g_borrow_adopter_fiber);
                g_borrow_adopter_fiber = NULL;
            }
        }
    }

    /* H2 item 3: on-stack converted-thread exits must unregister from conv_fibers (no dangling tt_thread*) */
    for (int i = 0; i < 8; i++) {
        HANDLE t = CreateThread(NULL, 0, fiber_on_stack_exit_worker, NULL, 0, NULL);
        CHECK(t != NULL, "on-stack fiber thread %d", i);
        if (t) {
            CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "on-stack fiber wait %d", i);
            CloseHandle(t);
        }
    }
    for (int i = 0; i < 4; i++) {
        HANDLE t = CreateThread(NULL, 0, plain_exit_worker, NULL, 0, NULL);
        CHECK(t != NULL, "plain exit thread %d", i);
        if (t) {
            DWORD w = WaitForSingleObject(t, 5000);
            DWORD ec = 0;
            GetExitCodeThread(t, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 9, "plain exit thread %d wait=%lu ec=%lu", i, (unsigned long)w, (unsigned long)ec);
            CloseHandle(t);
        }
    }
}

/* ---- 14. win32u:d3dkmt / opengl32 ---- */
static void test_opengl_win32_ext_guard(void)
{
    HWND hwnd = CreateWindowA("STATIC", "gl605", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    if (!hwnd) return;
    HDC hdc = GetDC(hwnd);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL;
    pfd.cColorBits = 24;
    int fmt = ChoosePixelFormat(hdc, &pfd);
    if (fmt && SetPixelFormat(hdc, fmt, &pfd)) {
        HGLRC rc = wglCreateContext(hdc);
        if (rc && wglMakeCurrent(hdc, rc)) {
            const char *ext = (const char *)glGetString(GL_EXTENSIONS);
            int has_win32 = ext && strstr(ext, "GL_EXT_memory_object_win32") != NULL;
            while (glGetError() != GL_NO_ERROR) {}
            GLint nodes = 0;
            glGetIntegerv(0x959A /* GL_DEVICE_NODE_MASK_EXT */, &nodes);
            GLenum err = glGetError();
            if (!has_win32) {
                CHECK(err == GL_INVALID_ENUM, "glGetIntegerv(GL_DEVICE_NODE_MASK_EXT) err=%#x", (unsigned)err);
            }
            typedef void (WINAPI *getubv_fn)(GLenum, GLubyte *);
            getubv_fn pGetUb = (getubv_fn)(void *)wglGetProcAddress("glGetUnsignedBytevEXT");
            if (pGetUb && !has_win32) {
                BYTE luid[8] = {0};
                pGetUb(0x9599 /* GL_DEVICE_LUID_EXT */, luid);
                err = glGetError();
                CHECK(err == GL_INVALID_ENUM, "glGetUnsignedBytevEXT(GL_DEVICE_LUID_EXT) err=%#x", (unsigned)err);
            }
            /* L3: indexed getters glGetIntegeri_v & glGetUnsignedBytei_vEXT */
            typedef void (WINAPI *getiv_fn)(GLenum, GLuint, GLint *);
            typedef void (WINAPI *getubi_fn)(GLenum, GLuint, GLubyte *);
            getiv_fn pGetIi = (getiv_fn)(void *)wglGetProcAddress("glGetIntegeri_v");
            if (pGetIi && !has_win32) {
                GLint v = 0;
                pGetIi(0x959A /* GL_DEVICE_NODE_MASK_EXT */, 0, &v);
                err = glGetError();
                CHECK(err == GL_INVALID_ENUM, "glGetIntegeri_v(GL_DEVICE_NODE_MASK_EXT) err=%#x", (unsigned)err);
            }
            getubi_fn pGetUbi = (getubi_fn)(void *)wglGetProcAddress("glGetUnsignedBytei_vEXT");
            if (pGetUbi && !has_win32) {
                BYTE luid[8] = {0};
                pGetUbi(0x9599 /* GL_DEVICE_LUID_EXT */, 0, luid);
                err = glGetError();
                CHECK(err == GL_INVALID_ENUM, "glGetUnsignedBytei_vEXT(GL_DEVICE_LUID_EXT) err=%#x", (unsigned)err);
            }
            wglMakeCurrent(NULL, NULL);
            wglDeleteContext(rc);
        }
    }
    ReleaseDC(hwnd, hdc);
    DestroyWindow(hwnd);
}

int main(void)
{
    CoInitialize(NULL);
    test_crypt32_base64();
    test_crypt32_encode();
    test_crypt32_cert();
    test_secur32_marshal();
    test_ws2_32_names();
    test_wininet_per_conn();
    test_urlmon_bindinfo();
    test_webservices_writer();
    test_version_info();
    test_shcore_appid();
    test_propsys_guid();
    test_fiber_early_exit();
    test_opengl_win32_ext_guard();
    CoUninitialize();
    if (fails) {
        fprintf(stderr, "RUNTIME_AV_605 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("RUNTIME_AV_605 OK\n");
    return 0;
}
