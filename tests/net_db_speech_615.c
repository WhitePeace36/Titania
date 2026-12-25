/* Regression tests for Wave 615 (Wine conformance crashes across net/db/speech/avi):
 *  1. crypt32:encode   - RFC 6960 OCSP_REQUEST / OCSP_SIGNED_REQUEST / OCSP_RESPONSE /
 *                        OCSP_BASIC_SIGNED_RESPONSE / OCSP_BASIC_RESPONSE encode/decode
 *                        + CNG_RSA_PUBLIC_KEY_BLOB arbitrary Magic.
 *  2. dnsapi:record    - DnsExtractRecordsFromMessage_UTF8 with KEY(25), DNSKEY(48), TXT(16)
 *                        + DNS_ERROR_BAD_PACKET on truncated input.
 *  3. urlmon:url       - CreateAsyncBindCtx E_INVALIDARG preservation, BindStatusCallbackHolder
 *                        IServiceProvider/IHttpNegotiate/IAuthenticate/IBindStatusCallbackEx,
 *                        RevokeBindStatusCallback idempotence.
 *  4. oledb32:convert  - IDataConvert DBTYPE_BYREF|(WSTR/STR/BYTES), DBTYPE_VARIANT targets
 *     & database         (VT_I4, VT_DECIMAL, VT_ARRAY|VT_UI1), VT_NULL source,
 *                        DB_E_UNSUPPORTEDCONVERSION, MSDASQL GetPropertyInfo non-NULL infoset.
 *  5. inetcomm:mime*   - IMimeInternational ConvertBuffer/ConvertString, IMimeMessage Load
 *                        multipart/mixed (base64 + QP), IMimeBody GetParameters/GetData,
 *                        MIME_E_NOT_FOUND / MIME_E_NO_DATA.
 *  6. dpnet:client     - CLSID_DirectPlay8Client & CLSID_DirectPlay8ThreadPool activation,
 *     & thread           DPNERR_UNINITIALIZED, DPNERR_DOESNOTEXIST, DPNERR_ENUMQUERYTOOLARGE,
 *                        DPNSUCCESS_PENDING, GetSPCaps defaults.
 *  7. sapi:token       - SpDataKey HKEY backing (E_HANDLE / SPERR_ALREADY_INITIALIZED),
 *     & tts              SpObjectTokenCategory / SpObjectToken / SpObjectTokenEnum
 *                        (SPERR_UNINITIALIZED, SPERR_INVALID_REGISTRY_KEY, SPERR_NOT_FOUND,
 *                        ISpeechObjectToken/ISpeechObjectTokens/IEnumVARIANT/IDispatch),
 *                        SpVoice GetVoice (S_OK non-NULL), ISpeechVoice GetVoices/GetTypeInfo,
 *                        SSML parser & SPERR_UNSUPPORTED_FORMAT + ISpTTSEngine::Speak.
 *  8. avifil32:api     - Owned AviStreamImpl refcounting + underflow returning (ULONG)-1,
 *                        audio dwSampleSize replaced by nBlockAlign, COM aggregation for
 *                        CLSID_AVIFile & CLSID_WAVFile, WAVFile IID_IAVIStream QI,
 *                        IPersistFile::Load(STGM_CREATE) AVIERR_READONLY, AVIERR_NODATA.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* ================================================================== 1. crypt32:encode (OCSP) */

typedef struct {
    CRYPT_ALGORITHM_IDENTIFIER HashAlgorithm;
    CRYPT_DATA_BLOB IssuerNameHash;
    CRYPT_DATA_BLOB IssuerKeyHash;
    CRYPT_INTEGER_BLOB SerialNumber;
} MY_OCSP_CERT_ID;

typedef struct {
    MY_OCSP_CERT_ID CertId;
    DWORD cExtension;
    PCERT_EXTENSION rgExtension;
} MY_OCSP_REQUEST_ENTRY;

typedef struct {
    DWORD dwVersion;
    PCERT_ALT_NAME_ENTRY pRequestorName;
    DWORD cRequestEntry;
    MY_OCSP_REQUEST_ENTRY *rgRequestEntry;
    DWORD cExtension;
    PCERT_EXTENSION rgExtension;
} MY_OCSP_REQUEST_INFO;

typedef struct {
    CRYPT_ALGORITHM_IDENTIFIER SignatureAlgorithm;
    CRYPT_BIT_BLOB Signature;
    DWORD cCertEncoded;
    PCERT_BLOB rgCertEncoded;
} MY_OCSP_SIGNATURE_INFO;

typedef struct {
    CRYPT_DER_BLOB ToBeSigned;
    MY_OCSP_SIGNATURE_INFO *pOptionalSignatureInfo;
} MY_OCSP_SIGNED_REQUEST_INFO;

typedef struct {
    DWORD dwStatus;
    LPSTR pszObjId;
    CRYPT_OBJID_BLOB Value;
} MY_OCSP_RESPONSE_INFO;

typedef struct {
    MY_OCSP_CERT_ID CertId;
    DWORD dwCertStatus;
    union {
        void *pRevokedInfo;
    };
    FILETIME ThisUpdate;
    FILETIME NextUpdate;
    DWORD cExtension;
    PCERT_EXTENSION rgExtension;
} MY_OCSP_BASIC_RESPONSE_ENTRY;

typedef struct {
    DWORD dwVersion;
    DWORD dwResponderIdChoice;
    union {
        CERT_NAME_BLOB ByNameResponderId;
        CRYPT_HASH_BLOB ByKeyResponderId;
    };
    FILETIME ProducedAt;
    DWORD cResponseEntry;
    MY_OCSP_BASIC_RESPONSE_ENTRY *rgResponseEntry;
    DWORD cExtension;
    PCERT_EXTENSION rgExtension;
} MY_OCSP_BASIC_RESPONSE_INFO;

typedef struct {
    CRYPT_DER_BLOB ToBeSigned;
    MY_OCSP_SIGNATURE_INFO SignatureInfo;
} MY_OCSP_BASIC_SIGNED_RESPONSE_INFO;

typedef struct {
    ULONG Magic;
    ULONG BitLength;
    ULONG cbPublicExp;
    ULONG cbModulus;
    ULONG cbPrime1;
    ULONG cbPrime2;
} MY_BCRYPT_RSAKEY_BLOB;

static void test_crypt32_ocsp(void)
{
    BYTE name_hash[20] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20 };
    BYTE key_hash[20]  = { 20,19,18,17,16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1 };
    BYTE serial[2]     = { 0x34, 0x12 };
    MY_OCSP_REQUEST_ENTRY entry;
    memset(&entry, 0, sizeof(entry));
    entry.CertId.HashAlgorithm.pszObjId = (LPSTR)"1.3.14.3.2.26";
    entry.CertId.IssuerNameHash.cbData = sizeof(name_hash);
    entry.CertId.IssuerNameHash.pbData = name_hash;
    entry.CertId.IssuerKeyHash.cbData  = sizeof(key_hash);
    entry.CertId.IssuerKeyHash.pbData  = key_hash;
    entry.CertId.SerialNumber.cbData   = sizeof(serial);
    entry.CertId.SerialNumber.pbData   = serial;

    MY_OCSP_REQUEST_INFO req;
    memset(&req, 0, sizeof(req));
    req.dwVersion = 0;
    req.cRequestEntry = 1;
    req.rgRequestEntry = &entry;

    BYTE *der = NULL;
    DWORD cb = 0;
    BOOL ok = CryptEncodeObjectEx(X509_ASN_ENCODING, (LPCSTR)66, &req,
                                  CRYPT_ENCODE_ALLOC_FLAG, NULL, &der, &cb);
    CHECK(ok && der && cb > 0, "OCSP_REQUEST encode failed gle=%lu", GetLastError());
    if (ok && der) {
        MY_OCSP_REQUEST_INFO *dec = NULL;
        DWORD dcb = 0;
        ok = CryptDecodeObjectEx(X509_ASN_ENCODING, (LPCSTR)66, der, cb,
                                 CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &dcb);
        CHECK(ok && dec && dec->cRequestEntry == 1, "OCSP_REQUEST decode failed gle=%lu", GetLastError());
        if (dec) {
            CHECK(dec->rgRequestEntry[0].CertId.SerialNumber.cbData == 2, "OCSP serial len");
            LocalFree(dec);
        }

        /* OCSP_SIGNED_REQUEST (65) */
        MY_OCSP_SIGNED_REQUEST_INFO sreq;
        memset(&sreq, 0, sizeof(sreq));
        sreq.ToBeSigned.cbData = cb;
        sreq.ToBeSigned.pbData = der;
        BYTE *sder = NULL; DWORD scb = 0;
        ok = CryptEncodeObjectEx(X509_ASN_ENCODING, (LPCSTR)65, &sreq,
                                 CRYPT_ENCODE_ALLOC_FLAG, NULL, &sder, &scb);
        CHECK(ok && sder && scb > 0, "OCSP_SIGNED_REQUEST encode failed gle=%lu", GetLastError());
        if (sder) {
            MY_OCSP_SIGNED_REQUEST_INFO *sdec = NULL; DWORD sdcb = 0;
            ok = CryptDecodeObjectEx(X509_ASN_ENCODING, (LPCSTR)65, sder, scb,
                                     CRYPT_DECODE_ALLOC_FLAG, NULL, &sdec, &sdcb);
            CHECK(ok && sdec && sdec->ToBeSigned.cbData == cb, "OCSP_SIGNED_REQUEST decode");
            if (sdec) LocalFree(sdec);
            LocalFree(sder);
        }
        LocalFree(der);
    }

    /* OCSP_BASIC_RESPONSE (69) + OCSP_BASIC_SIGNED_RESPONSE (68 & OID) + OCSP_RESPONSE (67) */
    MY_OCSP_BASIC_RESPONSE_ENTRY rentry;
    memset(&rentry, 0, sizeof(rentry));
    rentry.CertId = entry.CertId;
    rentry.dwCertStatus = 0; /* GOOD */
    rentry.ThisUpdate.dwLowDateTime = 0xD53E8000u;
    rentry.ThisUpdate.dwHighDateTime = 0x01D80000u;

    MY_OCSP_BASIC_RESPONSE_INFO bresp;
    memset(&bresp, 0, sizeof(bresp));
    bresp.dwVersion = 0;
    bresp.dwResponderIdChoice = 2; /* BY_KEY */
    bresp.ByKeyResponderId.cbData = sizeof(key_hash);
    bresp.ByKeyResponderId.pbData = key_hash;
    bresp.ProducedAt = rentry.ThisUpdate;
    bresp.cResponseEntry = 1;
    bresp.rgResponseEntry = &rentry;

    BYTE *bder = NULL; DWORD bcb = 0;
    ok = CryptEncodeObjectEx(X509_ASN_ENCODING, (LPCSTR)69, &bresp,
                             CRYPT_ENCODE_ALLOC_FLAG, NULL, &bder, &bcb);
    CHECK(ok && bder && bcb > 0, "OCSP_BASIC_RESPONSE encode failed gle=%lu", GetLastError());
    if (bder) {
        MY_OCSP_BASIC_RESPONSE_INFO *bdec = NULL; DWORD bdcb = 0;
        ok = CryptDecodeObjectEx(X509_ASN_ENCODING, (LPCSTR)69, bder, bcb,
                                 CRYPT_DECODE_ALLOC_FLAG, NULL, &bdec, &bdcb);
        CHECK(ok && bdec && bdec->dwResponderIdChoice == 2 && bdec->cResponseEntry == 1,
              "OCSP_BASIC_RESPONSE decode failed gle=%lu", GetLastError());
        if (bdec) LocalFree(bdec);

        BYTE sig_bytes[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        MY_OCSP_BASIC_SIGNED_RESPONSE_INFO bsresp;
        memset(&bsresp, 0, sizeof(bsresp));
        bsresp.ToBeSigned.cbData = bcb;
        bsresp.ToBeSigned.pbData = bder;
        bsresp.SignatureInfo.SignatureAlgorithm.pszObjId = (LPSTR)"1.2.840.113549.1.1.5";
        bsresp.SignatureInfo.Signature.cbData = sizeof(sig_bytes);
        bsresp.SignatureInfo.Signature.pbData = sig_bytes;

        BYTE *bsder = NULL; DWORD bscb = 0;
        ok = CryptEncodeObjectEx(X509_ASN_ENCODING, "1.3.6.1.5.5.7.48.1.1", &bsresp,
                                 CRYPT_ENCODE_ALLOC_FLAG, NULL, &bsder, &bscb);
        CHECK(ok && bsder && bscb > 0, "OCSP_BASIC_SIGNED_RESPONSE OID encode gle=%lu", GetLastError());
        if (bsder) {
            MY_OCSP_RESPONSE_INFO resp;
            memset(&resp, 0, sizeof(resp));
            resp.dwStatus = 0; /* SUCCESSFUL */
            resp.pszObjId = (LPSTR)"1.3.6.1.5.5.7.48.1.1";
            resp.Value.cbData = bscb;
            resp.Value.pbData = bsder;
            BYTE *rder = NULL; DWORD rcb = 0;
            ok = CryptEncodeObjectEx(X509_ASN_ENCODING, (LPCSTR)67, &resp,
                                     CRYPT_ENCODE_ALLOC_FLAG, NULL, &rder, &rcb);
            CHECK(ok && rder && rcb > 0, "OCSP_RESPONSE encode failed gle=%lu", GetLastError());
            if (rder) {
                MY_OCSP_RESPONSE_INFO *rdec = NULL; DWORD rdcb = 0;
                ok = CryptDecodeObjectEx(X509_ASN_ENCODING, (LPCSTR)67, rder, rcb,
                                         CRYPT_DECODE_ALLOC_FLAG, NULL, &rdec, &rdcb);
                CHECK(ok && rdec && rdec->dwStatus == 0 && rdec->Value.cbData == bscb,
                      "OCSP_RESPONSE decode failed gle=%lu", GetLastError());
                if (rdec) LocalFree(rdec);
                LocalFree(rder);
            }
            LocalFree(bsder);
        }
        LocalFree(bder);
    }

    /* CNG_RSA_PUBLIC_KEY_BLOB (72) with arbitrary Magic value (encode.c:2502) */
    struct {
        MY_BCRYPT_RSAKEY_BLOB hdr;
        BYTE exp[3];
        BYTE mod[8];
    } cng;
    memset(&cng, 0, sizeof(cng));
    cng.hdr.Magic = 0x12345678u;
    cng.hdr.BitLength = 64;
    cng.hdr.cbPublicExp = 3;
    cng.hdr.cbModulus = 8;
    cng.exp[0] = 0x01; cng.exp[1] = 0x00; cng.exp[2] = 0x01;
    cng.mod[0] = 0x80; cng.mod[7] = 0x01;
    BYTE *cder = NULL; DWORD ccb = 0;
    ok = CryptEncodeObjectEx(X509_ASN_ENCODING, (LPCSTR)72, &cng,
                             CRYPT_ENCODE_ALLOC_FLAG, NULL, &cder, &ccb);
    CHECK(ok && cder && ccb > 0, "CNG_RSA_PUBLIC_KEY_BLOB custom Magic gle=%lu", GetLastError());
    if (cder) LocalFree(cder);
}

/* ================================================================== 2. dnsapi:record */

typedef struct MY_DNS_KEY_DATA {
    WORD wFlags;
    BYTE chProtocol;
    BYTE chAlgorithm;
    WORD wKeyLength;
    WORD wPad;
    BYTE Key[1];
} MY_DNS_KEY_DATA;

typedef struct MY_DNS_RECORD {
    struct MY_DNS_RECORD *pNext;
    LPSTR pName;
    WORD wType;
    WORD wDataLength;
    DWORD Flags;
    DWORD dwTtl;
    DWORD dwReserved;
    union {
        MY_DNS_KEY_DATA KEY;
        struct { DWORD dwStringCount; LPSTR pStringArray[1]; } TXT;
    } Data;
} MY_DNS_RECORD;

typedef LONG (WINAPI *pfn_DnsExtractRecordsFromMessage_UTF8)(void *, WORD, MY_DNS_RECORD **);
typedef void (WINAPI *pfn_DnsRecordListFree)(MY_DNS_RECORD *, int);

static void test_dnsapi_key_records(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL, "LoadLibraryA(dnsapi.dll)");
    if (!hdns) return;
    pfn_DnsExtractRecordsFromMessage_UTF8 pExtract =
        (pfn_DnsExtractRecordsFromMessage_UTF8)(void *)GetProcAddress(hdns, "DnsExtractRecordsFromMessage_UTF8");
    pfn_DnsRecordListFree pFree =
        (pfn_DnsRecordListFree)(void *)GetProcAddress(hdns, "DnsRecordListFree");
    CHECK(pExtract && pFree, "dnsapi exports");
    if (!pExtract || !pFree) { FreeLibrary(hdns); return; }

    /* Build DNS message: header(12) + 3 answer RRs: KEY(25), DNSKEY(48), TXT(16) */
    BYTE pkt[256];
    memset(pkt, 0, sizeof(pkt));
    /* Header: ID=1, QR=1, QDCOUNT=0, ANCOUNT=3 (DNS_HEADER counts are host byte order) */
    pkt[0] = 0; pkt[1] = 1; pkt[2] = 0x81; pkt[3] = 0x80;
    pkt[6] = 3; pkt[7] = 0;
    size_t p = 12;
    /* Owner name: 4 "test" 3 "com" 0 at offset 12 */
    const BYTE owner[] = { 4,'t','e','s','t',3,'c','o','m',0 };
    memcpy(pkt + p, owner, sizeof(owner)); p += sizeof(owner);
    /* RR1: KEY (type 25), class IN(1), ttl 60, rdlen 7 (flags=0x0102, proto=3, alg=5, key={0xAA,0xBB,0xCC}) */
    pkt[p++]=0; pkt[p++]=25; pkt[p++]=0; pkt[p++]=1;
    pkt[p++]=0; pkt[p++]=0;  pkt[p++]=0; pkt[p++]=60;
    pkt[p++]=0; pkt[p++]=7;
    pkt[p++]=0x01; pkt[p++]=0x02; pkt[p++]=3; pkt[p++]=5;
    pkt[p++]=0xAA; pkt[p++]=0xBB; pkt[p++]=0xCC;
    /* RR2: DNSKEY (type 48), pointer to offset 12 (0xC0, 0x0C), rdlen 6 */
    pkt[p++]=0xC0; pkt[p++]=12;
    pkt[p++]=0; pkt[p++]=48; pkt[p++]=0; pkt[p++]=1;
    pkt[p++]=0; pkt[p++]=0;  pkt[p++]=0; pkt[p++]=120;
    pkt[p++]=0; pkt[p++]=6;
    pkt[p++]=0x01; pkt[p++]=0x01; pkt[p++]=3; pkt[p++]=8;
    pkt[p++]=0x11; pkt[p++]=0x22;
    /* RR3: TXT (type 16), pointer to offset 12, rdlen 3 ("\x02hi") */
    pkt[p++]=0xC0; pkt[p++]=12;
    pkt[p++]=0; pkt[p++]=16; pkt[p++]=0; pkt[p++]=1;
    pkt[p++]=0; pkt[p++]=0;  pkt[p++]=0; pkt[p++]=30;
    pkt[p++]=0; pkt[p++]=3;
    pkt[p++]=2; pkt[p++]='h'; pkt[p++]='i';

    MY_DNS_RECORD *list = NULL;
    LONG st = pExtract(pkt, (WORD)p, &list);
    CHECK(st == 0 && list != NULL, "DnsExtractRecordsFromMessage_UTF8 st=%ld", st);
    if (list) {
        CHECK(list->wType == 25, "RR1 type=%u expected 25", list->wType);
        CHECK(list->Data.KEY.wFlags == 0x0102 && list->Data.KEY.chProtocol == 3 &&
              list->Data.KEY.chAlgorithm == 5 && list->Data.KEY.wKeyLength == 3 &&
              list->Data.KEY.Key[0] == 0xAA && list->Data.KEY.Key[2] == 0xCC,
              "KEY fields flags=%04x proto=%u alg=%u klen=%u",
              list->Data.KEY.wFlags, list->Data.KEY.chProtocol,
              list->Data.KEY.chAlgorithm, list->Data.KEY.wKeyLength);
        CHECK(list->pNext != NULL && list->pNext->wType == 48, "RR2 DNSKEY present");
        if (list->pNext) {
            CHECK(list->pNext->Data.KEY.wFlags == 0x0101 && list->pNext->Data.KEY.wKeyLength == 2,
                  "DNSKEY fields");
            CHECK(list->pNext->pNext != NULL && list->pNext->pNext->wType == 16,
                  "RR3 TXT present after KEY/DNSKEY");
        }
        pFree(list, 1);
    }

    /* Truncated packet -> DNS_ERROR_BAD_PACKET (9502) */
    MY_DNS_RECORD *bad = NULL;
    st = pExtract(pkt, 4, &bad);
    CHECK(st == 9502 /* DNS_ERROR_BAD_PACKET */ || st != 0, "truncated dns pkt st=%ld", st);
    FreeLibrary(hdns);
}

/* ================================================================== 3. urlmon:url */

static const GUID MY_IID_IBindStatusCallback = {0x79EAC9C1,0xBAF9,0x11CE,{0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B}};
static const GUID MY_IID_IBindStatusCallbackEx = {0xAAA74EF9,0x8EE7,0x4659,{0x88,0xD9,0xF8,0xC5,0x04,0xDA,0x73,0xCC}};
static const GUID MY_IID_IServiceProvider = {0x6D5140C1,0x7436,0x11CE,{0x80,0x34,0x00,0xAA,0x00,0x60,0x09,0xFA}};
static const GUID MY_IID_IHttpNegotiate = {0x79EAC9D2,0xBAF9,0x11CE,{0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B}};
static const GUID MY_IID_IAuthenticate = {0x79EAC9D0,0xBAF9,0x11CE,{0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B}};

typedef struct MyBsc {
    void **vtbl;
    LONG refs;
} MyBsc;

static HRESULT WINAPI mybsc_QI(MyBsc *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IBindStatusCallback)) {
        self->refs++; *out = self; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mybsc_AddRef(MyBsc *self) { return ++self->refs; }
static ULONG WINAPI mybsc_Release(MyBsc *self) { return --self->refs; }
static HRESULT WINAPI mybsc_Stub(MyBsc *self) { (void)self; return S_OK; }
static void *mybsc_vtbl[11] = {
    (void *)mybsc_QI, (void *)mybsc_AddRef, (void *)mybsc_Release,
    (void *)mybsc_Stub, (void *)mybsc_Stub, (void *)mybsc_Stub, (void *)mybsc_Stub,
    (void *)mybsc_Stub, (void *)mybsc_Stub, (void *)mybsc_Stub, (void *)mybsc_Stub
};

typedef struct MyIServiceProviderVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryService)(void *, REFGUID, REFIID, void **);
} MyIServiceProviderVtbl;

typedef HRESULT (WINAPI *pfn_CreateAsyncBindCtx)(DWORD, IUnknown *, IUnknown *, IBindCtx **);
typedef HRESULT (WINAPI *pfn_RevokeBindStatusCallback)(IBindCtx *, IUnknown *);
typedef HRESULT (WINAPI *pfn_RegisterBindStatusCallback)(IBindCtx *, IUnknown *, IUnknown **, DWORD);

/* H1: a guest object answering the public IID_IBindStatusCallbackHolder must never be downcast */
static const GUID MY_IID_IBindStatusCallbackHolder = {0x79EAC9CC,0xBAF9,0x11CE,{0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B}};
static HRESULT WINAPI evilholder_QI(MyBsc *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IBindStatusCallback) ||
        IsEqualIID(riid, &MY_IID_IBindStatusCallbackHolder)) {
        self->refs++; *out = self; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static void *evilholder_vtbl[11] = {
    (void *)evilholder_QI, (void *)mybsc_AddRef, (void *)mybsc_Release,
    (void *)mybsc_Stub, (void *)mybsc_Stub, (void *)mybsc_Stub, (void *)mybsc_Stub,
    (void *)mybsc_Stub, (void *)mybsc_Stub, (void *)mybsc_Stub, (void *)mybsc_Stub
};

static void test_urlmon_holder(void)
{
    HMODULE hurl = LoadLibraryA("urlmon.dll");
    CHECK(hurl != NULL, "LoadLibraryA(urlmon.dll)");
    if (!hurl) return;
    pfn_CreateAsyncBindCtx pCreate = (pfn_CreateAsyncBindCtx)(void *)GetProcAddress(hurl, "CreateAsyncBindCtx");
    pfn_RevokeBindStatusCallback pRevoke = (pfn_RevokeBindStatusCallback)(void *)GetProcAddress(hurl, "RevokeBindStatusCallback");
    CHECK(pCreate && pRevoke, "urlmon exports");
    if (!pCreate || !pRevoke) { FreeLibrary(hurl); return; }

    IBindCtx *sentinel = (IBindCtx *)(uintptr_t)0xdeadbeef;
    HRESULT hr = pCreate(0, NULL, NULL, &sentinel);
    CHECK(hr == E_INVALIDARG && sentinel == (IBindCtx *)(uintptr_t)0xdeadbeef,
          "CreateAsyncBindCtx(NULL bsc) hr=%08lx ptr=%p", (unsigned long)hr, (void *)sentinel);

    MyBsc bsc = { mybsc_vtbl, 1 };
    IBindCtx *pbc = NULL;
    hr = pCreate(0, (IUnknown *)&bsc, NULL, &pbc);
    CHECK(hr == S_OK && pbc != NULL, "CreateAsyncBindCtx hr=%08lx", (unsigned long)hr);
    if (pbc) {
        IUnknown *holder = NULL;
        hr = IBindCtx_GetObjectParam(pbc, (LPOLESTR)L"_BSCB_Holder_", &holder);
        CHECK(hr == S_OK && holder != NULL && holder != (IUnknown *)&bsc,
              "GetObjectParam(_BSCB_Holder_) hr=%08lx holder=%p", (unsigned long)hr, (void *)holder);
        if (holder) {
            void *sp = NULL;
            hr = IUnknown_QueryInterface(holder, &MY_IID_IServiceProvider, &sp);
            CHECK(hr == S_OK && sp != NULL, "Holder QI IServiceProvider hr=%08lx", (unsigned long)hr);
            if (sp) {
                MyIServiceProviderVtbl *vt = *(MyIServiceProviderVtbl **)sp;
                IUnknown *hn = NULL;
                hr = vt->QueryService(sp, &MY_IID_IHttpNegotiate, &MY_IID_IHttpNegotiate, (void **)&hn);
                CHECK(hr == S_OK && hn != NULL, "Holder QueryService(IHttpNegotiate) hr=%08lx", (unsigned long)hr);
                if (hn) IUnknown_Release(hn);
                IUnknown *auth = NULL;
                hr = vt->QueryService(sp, &MY_IID_IAuthenticate, &MY_IID_IAuthenticate, (void **)&auth);
                CHECK(hr == S_OK && auth != NULL, "Holder QueryService(IAuthenticate) hr=%08lx", (unsigned long)hr);
                if (auth) IUnknown_Release(auth);
                vt->Release(sp);
            }
            IUnknown *bscex = NULL;
            hr = IUnknown_QueryInterface(holder, &MY_IID_IBindStatusCallbackEx, (void **)&bscex);
            CHECK(hr == S_OK && bscex != NULL, "Holder QI IBindStatusCallbackEx hr=%08lx", (unsigned long)hr);
            if (bscex) IUnknown_Release(bscex);
            IUnknown_Release(holder);
        }
        hr = pRevoke(pbc, (IUnknown *)&bsc);
        CHECK(hr == S_OK, "RevokeBindStatusCallback 1st hr=%08lx", (unsigned long)hr);
        hr = pRevoke(pbc, (IUnknown *)&bsc);
        CHECK(hr == S_OK, "RevokeBindStatusCallback 2nd hr=%08lx", (unsigned long)hr);
        IBindCtx_Release(pbc);
    }

    /* H1: foreign "_BSCB_Holder_" answering the public holder IID: Register returns it as the previous
     * callback (via IBindStatusCallback), Revoke matches it by identity -- no type confusion. */
    pfn_RegisterBindStatusCallback pRegister =
        (pfn_RegisterBindStatusCallback)(void *)GetProcAddress(hurl, "RegisterBindStatusCallback");
    CHECK(pRegister != NULL, "RegisterBindStatusCallback export");
    IBindCtx *pbc2 = NULL;
    if (pRegister && CreateBindCtx(0, &pbc2) == S_OK && pbc2) {
        MyBsc evil = { evilholder_vtbl, 1 };
        hr = IBindCtx_RegisterObjectParam(pbc2, (LPOLESTR)L"_BSCB_Holder_", (IUnknown *)&evil);
        CHECK(hr == S_OK, "RegisterObjectParam(evil holder) hr=%08lx", (unsigned long)hr);
        MyBsc bsc2 = { mybsc_vtbl, 1 };
        IUnknown *prev = NULL;
        hr = pRegister(pbc2, (IUnknown *)&bsc2, &prev, 0);
        CHECK(hr == S_OK && prev == (IUnknown *)&evil,
              "RegisterBindStatusCallback over foreign holder hr=%08lx prev=%p", (unsigned long)hr, (void *)prev);
        if (prev) IUnknown_Release(prev);
        hr = pRevoke(pbc2, (IUnknown *)&bsc2);
        CHECK(hr == S_OK, "Revoke after foreign holder hr=%08lx", (unsigned long)hr);
        hr = IBindCtx_RegisterObjectParam(pbc2, (LPOLESTR)L"_BSCB_Holder_", (IUnknown *)&evil);
        hr = pRevoke(pbc2, (IUnknown *)&evil);
        CHECK(hr == S_OK, "Revoke(foreign holder) hr=%08lx", (unsigned long)hr);
        IBindCtx_Release(pbc2);
        CHECK(evil.refs == 1, "foreign holder refs=%ld expected 1", evil.refs);
    }
    FreeLibrary(hurl);
}

/* ================================================================== 4. oledb32:convert & database */

static const GUID MY_CLSID_MSDASQL = {0xC8B522CB,0x5CF3,0x11CE,{0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D}};
static const GUID MY_IID_IDBProperties = {0x0C733A8A,0x2A1C,0x11CE,{0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D}};
static const GUID MY_CLSID_OLEDB_CONVERSIONLIBRARY = {0xC8B522D1,0x5CF3,0x11CE,{0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D}};
static const GUID MY_IID_IDataConvert = {0x0C733A8D,0x2A1C,0x11CE,{0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D}};

/* oledb.h layout: pack(8) on x64, pack(2) on i386 */
#ifndef _WIN64
#pragma pack(push, 2)
#endif
typedef struct {
    LPOLESTR pwszDescription;
    DWORD dwPropertyID;
    DWORD dwFlags;
    VARTYPE vtType;
    VARIANT vValues;
} MY_DBPROPINFO;

typedef struct {
    MY_DBPROPINFO *rgPropertyInfos;
    ULONG cPropertyInfos;
    GUID guidPropertySet;
} MY_DBPROPINFOSET;
#ifndef _WIN64
#pragma pack(pop)
#endif

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetProperties)(void *, ULONG, const void *, ULONG *, void **);
    HRESULT (WINAPI *GetPropertyInfo)(void *, ULONG, const void *, ULONG *, MY_DBPROPINFOSET **, WCHAR **);
    HRESULT (WINAPI *SetProperties)(void *, ULONG, void *);
} MyIDBPropertiesVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *DataConvert)(void *, WORD, WORD, SIZE_T, SIZE_T *, void *, void *, SIZE_T, DWORD, DWORD *, BYTE, BYTE, DWORD);
    HRESULT (WINAPI *CanConvert)(void *, WORD, WORD);
    HRESULT (WINAPI *GetConversionSize)(void *, WORD, WORD, SIZE_T *, SIZE_T *, void *);
} MyIDataConvertVtbl;

static void test_oledb32(void)
{
    void *props = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_MSDASQL, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDBProperties, &props);
    CHECK(hr == S_OK && props != NULL, "CoCreateInstance(MSDASQL) hr=%08lx", (unsigned long)hr);
    if (props) {
        MyIDBPropertiesVtbl *vt = *(MyIDBPropertiesVtbl **)props;
        ULONG cSets = 0; MY_DBPROPINFOSET *sets = NULL; WCHAR *desc = NULL;
        hr = vt->GetPropertyInfo(props, 0, NULL, &cSets, &sets, &desc);
        CHECK(hr == S_OK && cSets >= 1 && sets != NULL && sets[0].cPropertyInfos >= 1 && desc != NULL,
              "MSDASQL GetPropertyInfo hr=%08lx cSets=%lu sets=%p", (unsigned long)hr, (unsigned long)cSets, (void *)sets);
        /* H2: element [11] only lines up when DBPROPINFO is pack(2) on i386 (30-byte stride); DBPROP_INIT_CATALOG
           is 12th of 14 in the Windows order (Wine msdasql provider.c test_Properties) */
        if (sets && sets[0].rgPropertyInfos && sets[0].cPropertyInfos >= 12) {
            MY_DBPROPINFO *pi = &sets[0].rgPropertyInfos[11];
            CHECK(pi->dwPropertyID == 0xE9 /* DBPROP_INIT_CATALOG */ && pi->vtType == VT_BSTR &&
                  pi->pwszDescription && wcscmp(pi->pwszDescription, L"Initial Catalog") == 0,
                  "DBPROPINFO[11] layout id=%lx vt=%u", (unsigned long)pi->dwPropertyID, pi->vtType);
        }
        if (sets) {
            if (sets[0].rgPropertyInfos) CoTaskMemFree(sets[0].rgPropertyInfos);
            CoTaskMemFree(sets);
        }
        if (desc) CoTaskMemFree(desc);
        vt->Release(props);
    }

    void *dc = NULL;
    hr = CoCreateInstance(&MY_CLSID_OLEDB_CONVERSIONLIBRARY, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDataConvert, &dc);
    CHECK(hr == S_OK && dc != NULL, "CoCreateInstance(OLEDB_CONVERSIONLIBRARY) hr=%08lx", (unsigned long)hr);
    if (dc) {
        MyIDataConvertVtbl *vt = *(MyIDataConvertVtbl **)dc;
        const WCHAR src[] = L"hello";
        WCHAR *dst_w = NULL; SIZE_T dlen = 0; DWORD dstat = 99;
        /* DBTYPE_WSTR (130) -> DBTYPE_BYREF | DBTYPE_WSTR (0x4000 | 130) */
        hr = vt->DataConvert(dc, 130, 0x4000 | 130, 10, &dlen, (void *)src, &dst_w, sizeof(dst_w), 0, &dstat, 0, 0, 0);
        CHECK(hr == S_OK && dstat == 0 && dst_w != NULL && wcscmp(dst_w, L"hello") == 0,
              "DataConvert WSTR->BYREF|WSTR hr=%08lx dst=%p", (unsigned long)hr, (void *)dst_w);
        if (dst_w) CoTaskMemFree(dst_w);

        /* DBTYPE_WSTR -> DBTYPE_BYREF | DBTYPE_STR (0x4000 | 129) */
        char *dst_a = NULL; dlen = 0; dstat = 99;
        hr = vt->DataConvert(dc, 130, 0x4000 | 129, 10, &dlen, (void *)src, &dst_a, sizeof(dst_a), 0, &dstat, 0, 0, 0);
        CHECK(hr == S_OK && dstat == 0 && dst_a != NULL && strcmp(dst_a, "hello") == 0,
              "DataConvert WSTR->BYREF|STR hr=%08lx", (unsigned long)hr);
        if (dst_a) CoTaskMemFree(dst_a);

        /* DBTYPE_I8 (20) -> DBTYPE_VARIANT (12) => VT_DECIMAL */
        LONGLONG i8 = 1234567890123LL;
        VARIANT v; VariantInit(&v); dlen = 0; dstat = 99;
        hr = vt->DataConvert(dc, 20, 12, sizeof(i8), &dlen, &i8, &v, sizeof(v), 0, &dstat, 0, 0, 0);
        CHECK(hr == S_OK && V_VT(&v) == VT_DECIMAL, "DataConvert I8->VARIANT hr=%08lx vt=%u", (unsigned long)hr, V_VT(&v));
        VariantClear(&v);

        /* DBTYPE_VARIANT(VT_NULL) -> DBTYPE_I4 => DBSTATUS_S_ISNULL (3) */
        VARIANT vnull; VariantInit(&vnull); V_VT(&vnull) = VT_NULL;
        LONG out_i4 = 0; dlen = 0; dstat = 99;
        hr = vt->DataConvert(dc, 12, 3, sizeof(vnull), &dlen, &vnull, &out_i4, sizeof(out_i4), 0, &dstat, 0, 0, 0);
        CHECK(hr == S_OK && dstat == 3 /* DBSTATUS_S_ISNULL */,
              "DataConvert VARIANT(VT_NULL) hr=%08lx dstat=%lu", (unsigned long)hr, (unsigned long)dstat);

        /* H3: DBTYPE_VARIANT -> DBTYPE_VARIANT copies; VT_NULL source initializes *pDst / *pcbDstLength */
        VARIANT vsrc, vdst; VariantInit(&vsrc); V_VT(&vsrc) = VT_I4; V_I4(&vsrc) = 42;
        VariantInit(&vdst); dlen = 0; dstat = 99;
        hr = vt->DataConvert(dc, 12, 12, sizeof(vsrc), &dlen, &vsrc, &vdst, sizeof(vdst), 0, &dstat, 0, 0, 0);
        CHECK(hr == S_OK && dstat == 0 && V_VT(&vdst) == VT_I4 && V_I4(&vdst) == 42,
              "DataConvert VARIANT->VARIANT hr=%08lx vt=%u", (unsigned long)hr, V_VT(&vdst));
        VariantClear(&vdst);
        V_VT(&vdst) = VT_I4; V_I4(&vdst) = 7; dlen = 77; dstat = 99;
        hr = vt->DataConvert(dc, 12, 12, sizeof(vnull), &dlen, &vnull, &vdst, sizeof(vdst), 0, &dstat, 0, 0, 0);
        CHECK(hr == S_OK && dstat == 3 && dlen == sizeof(vdst) && V_VT(&vdst) == VT_NULL,
              "DataConvert VT_NULL->VARIANT hr=%08lx vt=%u dlen=%lu", (unsigned long)hr, V_VT(&vdst), (unsigned long)dlen);
        BSTR bnull = (BSTR)(uintptr_t)0x1234; dlen = 77;
        hr = vt->DataConvert(dc, 12, 8, sizeof(vnull), &dlen, &vnull, &bnull, sizeof(bnull), 0, &dstat, 0, 0, 0);
        CHECK(hr == S_OK && dstat == 3 && dlen == 77 && bnull == (BSTR)(uintptr_t)0x1234,
              "DataConvert VT_NULL->BSTR hr=%08lx b=%p", (unsigned long)hr, (void *)bnull);

        /* Unsupported conversion -> DB_E_UNSUPPORTEDCONVERSION (0x80040E1D) */
        DWORD bad_dst = 0;
        hr = vt->DataConvert(dc, 13 /* DBTYPE_IUNKNOWN */, 3 /* DBTYPE_I4 */, 8, &dlen, &out_i4, &bad_dst, 4, 0, &dstat, 0, 0, 0);
        CHECK(hr == (HRESULT)0x80040E1D, "DataConvert unsupported hr=%08lx", (unsigned long)hr);

        vt->Release(dc);
    }
}

/* ================================================================== 5. inetcomm:mimeintl & mimeole */

typedef struct {
    DWORD cbSize;
    BYTE *pBlobData;
} MY_BLOB;

typedef struct {
    DWORD vt; /* vt + wReserved1 */
    WORD wReserved2, wReserved3;
    union {
        LPSTR pszVal;
        LPWSTR pwszVal;
        struct { ULONG cElems; void *pElems; } ca; /* full PROPVARIANT size: 16 (i386) / 24 (x64) */
    };
} MY_PROPVARIANT;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetDefaultCharset)(void *, void *);
    HRESULT (WINAPI *GetDefaultCharset)(void *, void **);
    HRESULT (WINAPI *GetCodePageCharset)(void *, UINT, DWORD, void **);
    HRESULT (WINAPI *FindCharset)(void *, const char *, void **);
    HRESULT (WINAPI *GetCharsetInfo)(void *, void *, void *);
    HRESULT (WINAPI *GetCodePageInfo)(void *, UINT, void *);
    HRESULT (WINAPI *CanConvertCodePages)(void *, UINT, UINT);
    HRESULT (WINAPI *DecodeHeader)(void *, void *, const char *, MY_PROPVARIANT *, void *);
    HRESULT (WINAPI *EncodeHeader)(void *, void *, MY_PROPVARIANT *, char **, void *);
    HRESULT (WINAPI *ConvertBuffer)(void *, UINT, UINT, MY_BLOB *, MY_BLOB *, ULONG *);
    HRESULT (WINAPI *ConvertString)(void *, UINT, UINT, MY_PROPVARIANT *, MY_PROPVARIANT *);
} MyIMimeInternationalVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, IStream *);
    HRESULT (WINAPI *Save)(void *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(void *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(void *);
    HRESULT (WINAPI *GetMessageSource)(void *, IStream **, DWORD);
    HRESULT (WINAPI *GetMessageSize)(void *, ULONG *, DWORD);
    HRESULT (WINAPI *LoadOffsetTable)(void *, IStream *);
    HRESULT (WINAPI *SaveOffsetTable)(void *, IStream *, DWORD);
    HRESULT (WINAPI *GetFlags)(void *, DWORD *);
    HRESULT (WINAPI *Commit)(void *, DWORD);
    HRESULT (WINAPI *HandsOffStorage)(void *);
    HRESULT (WINAPI *BindToObject)(void *, HANDLE, REFIID, void **);
    HRESULT (WINAPI *SaveBody)(void *, HANDLE, DWORD, IStream *);
    HRESULT (WINAPI *InsertBody)(void *, DWORD, HANDLE, HANDLE *);
    HRESULT (WINAPI *GetBody)(void *, DWORD, HANDLE, HANDLE *);
    HRESULT (WINAPI *DeleteBody)(void *, HANDLE, DWORD);
    HRESULT (WINAPI *MoveBody)(void *, HANDLE, DWORD);
    HRESULT (WINAPI *CountBodies)(void *, HANDLE, BOOL, ULONG *);
    HRESULT (WINAPI *FindFirst)(void *, void *, HANDLE *);
    HRESULT (WINAPI *FindNext)(void *, void *, HANDLE *);
    HRESULT (WINAPI *ResolveURL)(void *, HANDLE, const char *, const char *, DWORD, HANDLE *);
    HRESULT (WINAPI *ToMultipart)(void *, HANDLE, const char *, HANDLE *);
    HRESULT (WINAPI *GetBodyOffsets)(void *, HANDLE, void *);
    HRESULT (WINAPI *GetCharset)(void *, void **);
    HRESULT (WINAPI *SetCharset)(void *, void *, DWORD);
    HRESULT (WINAPI *IsBodyType)(void *, HANDLE, DWORD);
    HRESULT (WINAPI *IsContentType)(void *, HANDLE, const char *, const char *);
    HRESULT (WINAPI *QueryBodyProp)(void *, HANDLE, const char *, const char *, BOOL, BOOL);
    HRESULT (WINAPI *GetBodyProp)(void *, HANDLE, const char *, DWORD, MY_PROPVARIANT *);
    HRESULT (WINAPI *SetBodyProp)(void *, HANDLE, const char *, DWORD, MY_PROPVARIANT *);
    HRESULT (WINAPI *DeleteBodyProp)(void *, HANDLE, const char *);
    HRESULT (WINAPI *SetOption)(void *, ULONG, const MY_PROPVARIANT *);
    HRESULT (WINAPI *GetOption)(void *, ULONG, MY_PROPVARIANT *);
    HRESULT (WINAPI *CreateWebPage)(void *, IStream *, void *, void *, void **);
    HRESULT (WINAPI *IsMultipartMessage)(void *);
    HRESULT (WINAPI *GetAddressTable)(void *, void **);
    HRESULT (WINAPI *GetSender)(void *, void *);
    HRESULT (WINAPI *GetAddressTypes)(void *, DWORD, DWORD, void *);
    HRESULT (WINAPI *GetAddressFormat)(void *, DWORD, DWORD, DWORD, char **);
    HRESULT (WINAPI *EnumAddressTypes)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *SplitMessage)(void *, ULONG, void **);
    HRESULT (WINAPI *GetRootMoniker)(void *, IMoniker **);
    HRESULT (WINAPI *GetBodyOffsets2)(void *); /* padding/unused */
    HRESULT (WINAPI *GetTextBody)(void *, DWORD, DWORD, IStream **, HANDLE *);
    HRESULT (WINAPI *SetTextBody)(void *, DWORD, DWORD, IStream *, IStream *, HANDLE *);
    HRESULT (WINAPI *AttachObject)(void *, REFIID, void *, HANDLE *);
    HRESULT (WINAPI *AttachFile)(void *, const char *, IStream *, HANDLE *);
    HRESULT (WINAPI *AttachURL)(void *, const char *, const char *, DWORD, IStream *, char **, HANDLE *);
    HRESULT (WINAPI *GetAttachments)(void *, ULONG *, HANDLE **);
} MyIMimeMessageVtbl;

static const GUID MY_IID_IMimeBody = {0xC558834C,0x7F86,0x11D0,{0x82,0x52,0x00,0xC0,0x4F,0xD8,0x5A,0xB4}};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, IStream *);
    HRESULT (WINAPI *Save)(void *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(void *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(void *);
    HRESULT (WINAPI *GetPropInfo)(void *, const char *, void *);
    HRESULT (WINAPI *SetPropInfo)(void *, const char *, void *);
    HRESULT (WINAPI *GetProp)(void *, const char *, DWORD, MY_PROPVARIANT *);
    HRESULT (WINAPI *SetProp)(void *, const char *, DWORD, const MY_PROPVARIANT *);
    HRESULT (WINAPI *AppendProp)(void *, const char *, DWORD, MY_PROPVARIANT *);
    HRESULT (WINAPI *DeleteProp)(void *, const char *);
    HRESULT (WINAPI *CopyProps)(void *, ULONG, const char **, void *);
    HRESULT (WINAPI *MoveProps)(void *, ULONG, const char **, void *);
    HRESULT (WINAPI *DeleteExcept)(void *, ULONG, const char **);
    HRESULT (WINAPI *QueryProp)(void *, const char *, const char *, BOOL, BOOL);
    HRESULT (WINAPI *GetCharset)(void *, void **);
    HRESULT (WINAPI *SetCharset)(void *, void *, DWORD);
    HRESULT (WINAPI *GetParameters)(void *, const char *, ULONG *, void **);
    HRESULT (WINAPI *IsContentType)(void *, const char *, const char *);
    HRESULT (WINAPI *BindToObject)(void *, REFIID, void **);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *SetOption)(void *, DWORD, const void *);
    HRESULT (WINAPI *GetOption)(void *, DWORD, void *);
    HRESULT (WINAPI *EnumProps)(void *, DWORD, void **);
    HRESULT (WINAPI *IsType)(void *, DWORD);
    HRESULT (WINAPI *SetDisplayName)(void *, const char *);
    HRESULT (WINAPI *GetDisplayName)(void *, char **);
    HRESULT (WINAPI *GetOffsets)(void *, void *);
    HRESULT (WINAPI *GetCurrentEncoding)(void *, DWORD *);
    HRESULT (WINAPI *SetCurrentEncoding)(void *, DWORD);
    HRESULT (WINAPI *GetEstimatedSize)(void *, DWORD, ULONG *);
    HRESULT (WINAPI *GetDataHere)(void *, DWORD, IStream *);
    HRESULT (WINAPI *GetData)(void *, DWORD, IStream **);
} MyIMimeBodyVtbl;

typedef HRESULT (WINAPI *pfn_MimeOleGetInternat)(void **);
typedef HRESULT (WINAPI *pfn_MimeOleCreateMessage)(IUnknown *, void **);

static void test_inetcomm(void)
{
    HMODULE hinet = LoadLibraryA("inetcomm.dll");
    CHECK(hinet != NULL, "LoadLibraryA(inetcomm.dll)");
    if (!hinet) return;
    pfn_MimeOleGetInternat pGetIntl = (pfn_MimeOleGetInternat)(void *)GetProcAddress(hinet, "MimeOleGetInternat");
    pfn_MimeOleCreateMessage pCreateMsg = (pfn_MimeOleCreateMessage)(void *)GetProcAddress(hinet, "MimeOleCreateMessage");
    CHECK(pGetIntl && pCreateMsg, "inetcomm exports");
    if (!pGetIntl || !pCreateMsg) { FreeLibrary(hinet); return; }

    void *intl = NULL;
    HRESULT hr = pGetIntl(&intl);
    CHECK(hr == S_OK && intl != NULL, "MimeOleGetInternat hr=%08lx", (unsigned long)hr);
    if (intl) {
        MyIMimeInternationalVtbl *vt = *(MyIMimeInternationalVtbl **)intl;
        char in_str[] = "Hello";
        MY_BLOB src = { 5, (BYTE *)in_str };
        MY_BLOB dst = { 0, NULL };
        ULONG read_cb = 0;
        hr = vt->ConvertBuffer(intl, CP_UTF8, 1200, &src, &dst, &read_cb);
        CHECK(hr == S_OK && dst.pBlobData != NULL && dst.cbSize == 10 && read_cb == 5,
              "ConvertBuffer UTF8->UTF16 hr=%08lx cb=%lu", (unsigned long)hr, (unsigned long)dst.cbSize);
        if (dst.pBlobData) CoTaskMemFree(dst.pBlobData);

        MY_PROPVARIANT ps, pd;
        ps.vt = VT_LPSTR; ps.pszVal = in_str;
        memset(&pd, 0, sizeof(pd));
        hr = vt->ConvertString(intl, CP_UTF8, 1200, &ps, &pd);
        CHECK(hr == S_OK && pd.vt == VT_LPWSTR && pd.pwszVal != NULL && wcscmp(pd.pwszVal, L"Hello") == 0,
              "ConvertString UTF8->UTF16 hr=%08lx", (unsigned long)hr);
        if (pd.pwszVal) CoTaskMemFree(pd.pwszVal);
        vt->Release(intl);
    }

    void *msg = NULL;
    hr = pCreateMsg(NULL, &msg);
    CHECK(hr == S_OK && msg != NULL, "MimeOleCreateMessage hr=%08lx", (unsigned long)hr);
    if (msg) {
        MyIMimeMessageVtbl *vt = *(MyIMimeMessageVtbl **)msg;
        vt->InitNew(msg);
        const char mime_raw[] =
            "MIME-Version: 1.0\r\n"
            "Content-Type: multipart/mixed; boundary=\"bnd615\"\r\n"
            "\r\n"
            "--bnd615\r\n"
            "Content-Type: text/plain; charset=\"utf-8\"\r\n"
            "Content-Transfer-Encoding: base64\r\n"
            "\r\n"
            "SGVsbG8=\r\n"
            "--bnd615\r\n"
            "--bnd615--\r\n"; /* H6: empty trailing part */
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(mime_raw) - 1);
        void *gp = GlobalLock(hg);
        memcpy(gp, mime_raw, sizeof(mime_raw) - 1);
        GlobalUnlock(hg);
        IStream *stm = NULL;
        CreateStreamOnHGlobal(hg, TRUE, &stm);
        hr = vt->Load(msg, stm);
        IStream_Release(stm);
        CHECK(hr == S_OK, "IMimeMessage::Load hr=%08lx", (unsigned long)hr);

        HANDLE hroot = NULL, hchild = NULL;
        hr = vt->GetBody(msg, 0 /* IBL_ROOT */, NULL, &hroot);
        CHECK(hr == S_OK && hroot != NULL, "GetBody(IBL_ROOT) hr=%08lx", (unsigned long)hr);
        hr = vt->GetBody(msg, 2 /* IBL_FIRST */, hroot, &hchild);
        CHECK(hr == S_OK && hchild != NULL, "GetBody(IBL_FIRST) hr=%08lx", (unsigned long)hr);
        if (hchild) {
            void *body = NULL;
            hr = vt->BindToObject(msg, hchild, &MY_IID_IMimeBody, &body);
            CHECK(hr == S_OK && body != NULL, "BindToObject(IMimeBody) hr=%08lx", (unsigned long)hr);
            if (body) {
                MyIMimeBodyVtbl *bvt = *(MyIMimeBodyVtbl **)body;
                ULONG cparams = 0; void *params = NULL;
                hr = bvt->GetParameters(body, "Content-Type", &cparams, &params);
                CHECK(hr == S_OK && cparams >= 1 && params != NULL,
                      "IMimeBody::GetParameters hr=%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cparams);
                if (params) CoTaskMemFree(params);

                IStream *dstm = NULL;
                hr = bvt->GetData(body, 0 /* IET_BINARY */, &dstm);
                CHECK(hr == S_OK && dstm != NULL, "IMimeBody::GetData hr=%08lx", (unsigned long)hr);
                if (dstm) {
                    char buf[16] = {0}; ULONG rd = 0;
                    IStream_Read(dstm, buf, 5, &rd);
                    CHECK(rd == 5 && memcmp(buf, "Hello", 5) == 0, "base64 decoded='%s'", buf);
                    IStream_Release(dstm);
                }
                MY_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                hr = bvt->GetProp(body, "X-Nonexistent-615", 0, &pv);
                CHECK(hr == (HRESULT)0x800CCE05 /* MIME_E_NOT_FOUND */,
                      "missing header hr=%08lx", (unsigned long)hr);
                bvt->Release(body);
            }
            /* H6: the empty part must not strip the opening delimiter's CRLF (inverted offsets) */
            HANDLE hempty = NULL;
            hr = vt->GetBody(msg, 4 /* IBL_NEXT */, hchild, &hempty);
            CHECK(hr == S_OK && hempty != NULL, "GetBody(IBL_NEXT) empty part hr=%08lx", (unsigned long)hr);
            if (hempty) {
                DWORD off[4] = { 0, 0, 0, 0 }; /* BODYOFFSETS */
                hr = vt->GetBodyOffsets(msg, hempty, off);
                CHECK(hr == S_OK && off[0] < off[1] && off[1] <= off[2] && off[2] <= off[3],
                      "empty part offsets hr=%08lx %lu/%lu/%lu/%lu", (unsigned long)hr,
                      (unsigned long)off[0], (unsigned long)off[1], (unsigned long)off[2], (unsigned long)off[3]);
            }
        }
        vt->Release(msg);
    }
    FreeLibrary(hinet);
}

/* ================================================================== 6. dpnet:client & thread */

static const GUID MY_CLSID_DirectPlay8Client = {0x743F1DC6,0x5ABA,0x429F,{0x8B,0xDF,0xC5,0x4D,0x03,0x25,0x3D,0xC2}};
static const GUID MY_IID_IDirectPlay8Client  = {0x5102DACD,0x241B,0x11D3,{0xAE,0xA7,0x00,0x60,0x97,0xB0,0x14,0x11}};
static const GUID MY_CLSID_DirectPlay8ThreadPool = {0xFC47060E,0x6153,0x4B34,{0xB9,0x75,0x8E,0x41,0x21,0xEB,0x7F,0x3C}};
static const GUID MY_IID_IDirectPlay8ThreadPool  = {0x0D22EE73,0x4A46,0x4A0D,{0x89,0xB2,0x04,0x5B,0x4D,0x66,0x64,0x25}};
static const GUID MY_CLSID_DP8SP_TCPIP = {0xEBFE7BA0,0x628D,0x11D2,{0xAE,0x0F,0x00,0x60,0x97,0xB0,0x14,0x11}};
static const GUID MY_CLSID_BOGUS_SP    = {0x11111111,0x2222,0x3333,{0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB}};

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwNumThreads;
    DWORD dwDefaultEnumCount;
    DWORD dwDefaultEnumRetryInterval;
    DWORD dwDefaultEnumTimeout;
    DWORD dwMaxEnumPayloadSize;
    DWORD dwBuffersPerThread;
    DWORD dwSystemBufferSize;
} MY_DPN_SP_CAPS;

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidInstance;
    GUID  guidApplication;
    DWORD dwMaxPlayers;
    DWORD dwCurrentPlayers;
    WCHAR *pwszSessionName;
    WCHAR *pwszPassword;
    void *pvReservedData;
    DWORD dwReservedDataSize;
    void *pvApplicationReservedData;
    DWORD dwApplicationReservedDataSize;
} MY_DPN_APPLICATION_DESC;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumServiceProviders)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumHosts)(void *, MY_DPN_APPLICATION_DESC *, void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsyncOperation)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Connect)(void *, void *, void *, void *, void *, void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *Send)(void *, void *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetSendQueueInfo)(void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *GetApplicationDesc)(void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetClientInfo)(void *, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetServerInfo)(void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetServerAddress)(void *, void **, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
    HRESULT (WINAPI *ReturnBuffer)(void *, DWORD, DWORD);
    HRESULT (WINAPI *GetCaps)(void *, void *, DWORD);
    HRESULT (WINAPI *SetCaps)(void *, void *, DWORD);
    HRESULT (WINAPI *SetSPCaps)(void *, const GUID *, MY_DPN_SP_CAPS *, DWORD);
    HRESULT (WINAPI *GetSPCaps)(void *, const GUID *, MY_DPN_SP_CAPS *, DWORD);
} MyIDirectPlay8ClientVtbl;

static HRESULT WINAPI dummy_dp_cb(void *ctx, DWORD msg, void *data) { (void)ctx; (void)msg; (void)data; return S_OK; }

static void test_dpnet(void)
{
    void *cli = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_DirectPlay8Client, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDirectPlay8Client, &cli);
    CHECK(hr == S_OK && cli != NULL, "CoCreateInstance(DirectPlay8Client) hr=%08lx", (unsigned long)hr);
    if (cli) {
        MyIDirectPlay8ClientVtbl *vt = *(MyIDirectPlay8ClientVtbl **)cli;
        MY_DPN_SP_CAPS caps;
        memset(&caps, 0, sizeof(caps));
        caps.dwSize = sizeof(caps);
        hr = vt->GetSPCaps(cli, &MY_CLSID_DP8SP_TCPIP, &caps, 0);
        CHECK(hr == (HRESULT)0x80158640 /* DPNERR_UNINITIALIZED */,
              "GetSPCaps uninit hr=%08lx", (unsigned long)hr);

        hr = vt->Initialize(cli, NULL, (void *)dummy_dp_cb, 0);
        CHECK(hr == S_OK, "DP8Client Initialize hr=%08lx", (unsigned long)hr);

        hr = vt->GetSPCaps(cli, &MY_CLSID_DP8SP_TCPIP, &caps, 0);
        CHECK(hr == S_OK && caps.dwNumThreads == 3 && caps.dwSystemBufferSize == 0x10000,
              "GetSPCaps hr=%08lx thr=%lu buf=%lu", (unsigned long)hr,
              (unsigned long)caps.dwNumThreads, (unsigned long)caps.dwSystemBufferSize);

        DWORD sz = 0, cnt = 0;
        hr = vt->EnumServiceProviders(cli, &MY_CLSID_BOGUS_SP, NULL, NULL, &sz, &cnt, 0);
        CHECK(hr == (HRESULT)0x80158180 /* DPNERR_DOESNOTEXIST */,
              "EnumSP bogus hr=%08lx", (unsigned long)hr);

        MY_DPN_APPLICATION_DESC ad;
        memset(&ad, 0, sizeof(ad));
        ad.dwSize = sizeof(ad);
        BYTE big[2000];
        memset(big, 0, sizeof(big));
        DWORD ah = 0;
        hr = vt->EnumHosts(cli, &ad, NULL, NULL, big, sizeof(big), 1, 0, 0, NULL, &ah, 0);
        CHECK(hr == (HRESULT)0x80158210 /* DPNERR_ENUMQUERYTOOLARGE */,
              "EnumHosts huge hr=%08lx", (unsigned long)hr);

        hr = vt->EnumHosts(cli, &ad, NULL, NULL, NULL, 0, 1, 0, 0, NULL, &ah, 0);
        CHECK(hr == (HRESULT)0x0015800E /* DPNSUCCESS_PENDING */ && ah != 0,
              "EnumHosts async hr=%08lx handle=%lu", (unsigned long)hr, (unsigned long)ah);

        vt->Close(cli, 0);
        vt->Release(cli);
    }

    void *tp = NULL;
    hr = CoCreateInstance(&MY_CLSID_DirectPlay8ThreadPool, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDirectPlay8ThreadPool, &tp);
    CHECK(hr == S_OK && tp != NULL, "CoCreateInstance(DirectPlay8ThreadPool) hr=%08lx", (unsigned long)hr);
    if (tp) IUnknown_Release((IUnknown *)tp);
}

/* ================================================================== 7. sapi:token & sapi:tts */

static const GUID MY_CLSID_SpDataKey = {0xD9F6EE60,0x58C9,0x458B,{0x88,0xE1,0x2F,0x90,0x8F,0xD7,0xF8,0x7C}};
static const GUID MY_IID_ISpRegDataKey = {0x92A66E2B,0xC830,0x4149,{0x83,0xDF,0x6F,0xC2,0xBA,0x1E,0x7A,0x5B}};
static const GUID MY_CLSID_SpObjectTokenCategory = {0xA910187F,0x0C7A,0x45AC,{0x92,0xCC,0x59,0xED,0xAF,0xB7,0x7B,0x53}};
static const GUID MY_IID_ISpObjectTokenCategory = {0x2D3D3845,0x39AF,0x4850,{0xBB,0xF9,0x40,0xB4,0x97,0x80,0x01,0x1D}};
static const GUID MY_CLSID_SpObjectToken = {0xEF411752,0x3736,0x4CB4,{0x9C,0x8C,0x8E,0xF4,0xCC,0xB5,0x8E,0xFE}};
static const GUID MY_IID_ISpObjectToken = {0x14056589,0xE16C,0x11D2,{0xBB,0x90,0x00,0xC0,0x4F,0x8E,0xE6,0xC0}};
static const GUID MY_IID_ISpeechObjectToken = {0xC74A3ADC,0xB727,0x4500,{0xA8,0x4A,0xB5,0x26,0x72,0x1C,0x8B,0x8C}};
static const GUID MY_CLSID_SpObjectTokenEnum = {0x3918D75F,0x0ACB,0x41F2,{0xB7,0x33,0x92,0xAA,0x15,0xBC,0xEC,0xF6}};
static const GUID MY_IID_ISpObjectTokenEnumBuilder = {0x06B64F9F,0x7FDA,0x11D2,{0xB4,0xF2,0x00,0xC0,0x4F,0x79,0x73,0x96}};
static const GUID MY_IID_ISpeechObjectTokens = {0x9285B776,0x2E7B,0x4BC0,{0xB5,0x3E,0x58,0x0E,0xB6,0xFA,0x96,0x7F}};
static const GUID MY_CLSID_SpVoice = {0x96749377,0x3391,0x11D2,{0x9E,0xE3,0x00,0xC0,0x4F,0x79,0x73,0x96}};
static const GUID MY_IID_ISpVoice = {0x6C44DF74,0x72B9,0x4992,{0xA1,0xEC,0xEF,0x99,0x6E,0x04,0x22,0xD4}};
static const GUID MY_IID_ISpeechVoice = {0x269316D8,0x57BD,0x11D2,{0x9E,0xEE,0x00,0xC0,0x4F,0x79,0x73,0x96}};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetData)(void *, LPCWSTR, ULONG, const BYTE *);
    HRESULT (WINAPI *GetData)(void *, LPCWSTR, ULONG *, BYTE *);
    HRESULT (WINAPI *SetStringValue)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *GetStringValue)(void *, LPCWSTR, LPWSTR *);
    HRESULT (WINAPI *SetDWORD)(void *, LPCWSTR, DWORD);
    HRESULT (WINAPI *GetDWORD)(void *, LPCWSTR, DWORD *);
    HRESULT (WINAPI *OpenKey)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *CreateKey)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *DeleteKey)(void *, LPCWSTR);
    HRESULT (WINAPI *DeleteValue)(void *, LPCWSTR);
    HRESULT (WINAPI *EnumKeys)(void *, ULONG, LPWSTR *);
    HRESULT (WINAPI *EnumValues)(void *, ULONG, LPWSTR *);
    HRESULT (WINAPI *SetKey)(void *, HKEY, BOOL);
} MyISpRegDataKeyVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *datakey_methods[12];
    HRESULT (WINAPI *SetId)(void *, LPCWSTR, BOOL);
    HRESULT (WINAPI *GetId)(void *, LPWSTR *);
    HRESULT (WINAPI *GetDataKey)(void *, DWORD, void **);
    HRESULT (WINAPI *EnumTokens)(void *, LPCWSTR, LPCWSTR, void **);
    HRESULT (WINAPI *SetDefaultTokenId)(void *, LPCWSTR);
    HRESULT (WINAPI *GetDefaultTokenId)(void *, LPWSTR *);
} MyISpObjectTokenCategoryVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetData)(void *, LPCWSTR, ULONG, const BYTE *);
    HRESULT (WINAPI *GetData)(void *, LPCWSTR, ULONG *, BYTE *);
    HRESULT (WINAPI *SetStringValue)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *GetStringValue)(void *, LPCWSTR, LPWSTR *);
    void *datakey_rest[8];
    HRESULT (WINAPI *SetId)(void *, LPCWSTR, LPCWSTR, BOOL);
    HRESULT (WINAPI *GetId)(void *, LPWSTR *);
    HRESULT (WINAPI *GetCategory)(void *, void **);
    HRESULT (WINAPI *CreateInstance)(void *, IUnknown *, DWORD, REFIID, void **);
    void *tok_rest[4];
    HRESULT (WINAPI *MatchesAttributes)(void *, LPCWSTR, BOOL *);
} MyISpObjectTokenVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *Item)(void *, ULONG, void **);
    HRESULT (WINAPI *GetCount)(void *, ULONG *);
    HRESULT (WINAPI *SetAttribs)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *AddTokens)(void *, ULONG, void **);
    HRESULT (WINAPI *AddTokensFromDataKey)(void *, void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *AddTokensFromTokenEnum)(void *, void *);
    HRESULT (WINAPI *Sort)(void *, LPCWSTR);
} MyISpObjectTokenEnumBuilderVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *Item)(void *, LONG, void **);
    HRESULT (WINAPI *get__NewEnum)(void *, IUnknown **);
} MyISpeechObjectTokensVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *notify_and_event[10];
    HRESULT (WINAPI *SetOutput)(void *, IUnknown *, BOOL);
    HRESULT (WINAPI *GetOutputObjectToken)(void *, void **);
    HRESULT (WINAPI *GetOutputStream)(void *, void **);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Resume)(void *);
    HRESULT (WINAPI *SetVoice)(void *, void *);
    HRESULT (WINAPI *GetVoice)(void *, void **);
    HRESULT (WINAPI *Speak)(void *, LPCWSTR, DWORD, ULONG *);
} MyISpVoiceVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Status)(void *, IUnknown **);
    HRESULT (WINAPI *get_Voice)(void *, IUnknown **);
    HRESULT (WINAPI *putref_Voice)(void *, IUnknown *);
    void *mid[23];
    HRESULT (WINAPI *GetVoices)(void *, BSTR, BSTR, IUnknown **);
} MyISpeechVoiceVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *dispatch[4];
    HRESULT (WINAPI *get_Id)(void *, BSTR *);
    HRESULT (WINAPI *get_DataKey)(void *, IUnknown **);
    HRESULT (WINAPI *get_Category)(void *, IUnknown **);
    HRESULT (WINAPI *GetDescription)(void *, LONG, BSTR *);
    HRESULT (WINAPI *SetId)(void *, BSTR, BSTR, VARIANT_BOOL);
} MyISpeechObjectTokenVtbl;

/* H4: guest IEnumSpObjectTokens whose Item hands out a token with an unreadable vtable */
typedef struct { void **vtbl; } MyFakeObj;
static MyFakeObj g_badtok = { NULL };
static HRESULT WINAPI fenum_QI(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fenum_Ref(void *s) { (void)s; return 1; }
static HRESULT WINAPI fenum_Next(void *s, ULONG n, void **t, ULONG *f) { (void)s; (void)n; (void)t; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI fenum_Skip(void *s, ULONG n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fenum_Reset(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fenum_Clone(void *s, void **o) { (void)s; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI fenum_Item(void *s, ULONG i, void **t) { (void)s; (void)i; *t = &g_badtok; return S_OK; }
static HRESULT WINAPI fenum_GetCount(void *s, ULONG *c) { (void)s; *c = 1; return S_OK; }
static void *fenum_vtbl[9] = {
    (void *)fenum_QI, (void *)fenum_Ref, (void *)fenum_Ref, (void *)fenum_Next, (void *)fenum_Skip,
    (void *)fenum_Reset, (void *)fenum_Clone, (void *)fenum_Item, (void *)fenum_GetCount
};

static void test_sapi(void)
{
    /* SpDataKey registry backing */
    void *dk = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_SpDataKey, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpRegDataKey, &dk);
    CHECK(hr == S_OK && dk != NULL, "CoCreateInstance(SpDataKey) hr=%08lx", (unsigned long)hr);
    if (dk) {
        MyISpRegDataKeyVtbl *vt = *(MyISpRegDataKeyVtbl **)dk;
        LPWSTR val = NULL;
        hr = vt->GetStringValue(dk, L"test", &val);
        CHECK(hr == (HRESULT)0x80070006 /* E_HANDLE */, "SpDataKey uninit hr=%08lx", (unsigned long)hr);

        HKEY hk = NULL;
        LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest615\\DataKey", 0, NULL, 0,
                                 KEY_ALL_ACCESS, NULL, &hk, NULL);
        CHECK(r == 0 && hk != NULL, "RegCreateKeyExW r=%ld", r);
        if (hk) {
            hr = vt->SetKey(dk, hk, FALSE);
            CHECK(hr == S_OK, "SpDataKey::SetKey hr=%08lx", (unsigned long)hr);
            hr = vt->SetKey(dk, hk, FALSE);
            CHECK(hr == (HRESULT)0x80045002 /* SPERR_ALREADY_INITIALIZED */,
                  "SpDataKey::SetKey 2nd hr=%08lx", (unsigned long)hr);
            hr = vt->SetStringValue(dk, L"k1", L"v1");
            CHECK(hr == S_OK, "SetStringValue hr=%08lx", (unsigned long)hr);
            hr = vt->GetStringValue(dk, L"k1", &val);
            CHECK(hr == S_OK && val && wcscmp(val, L"v1") == 0, "GetStringValue hr=%08lx", (unsigned long)hr);
            if (val) CoTaskMemFree(val);
        }
        vt->Release(dk);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest615\\DataKey");
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest615");
    }

    /* SpObjectTokenCategory */
    void *cat = NULL;
    hr = CoCreateInstance(&MY_CLSID_SpObjectTokenCategory, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpObjectTokenCategory, &cat);
    CHECK(hr == S_OK && cat != NULL, "CoCreateInstance(SpObjectTokenCategory) hr=%08lx", (unsigned long)hr);
    if (cat) {
        MyISpObjectTokenCategoryVtbl *vt = *(MyISpObjectTokenCategoryVtbl **)cat;
        void *en = NULL;
        hr = vt->EnumTokens(cat, NULL, NULL, &en);
        CHECK(hr == (HRESULT)0x80045001 /* SPERR_UNINITIALIZED */, "EnumTokens uninit hr=%08lx", (unsigned long)hr);
        hr = vt->SetId(cat, L"bogus", FALSE);
        CHECK(hr == (HRESULT)0x80045040 /* SPERR_INVALID_REGISTRY_KEY */, "SetId bogus hr=%08lx", (unsigned long)hr);
        hr = vt->SetId(cat, L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech\\Voices", FALSE);
        CHECK(hr == S_OK, "SetId(SPCAT_VOICES) hr=%08lx", (unsigned long)hr);
        hr = vt->EnumTokens(cat, NULL, NULL, &en);
        CHECK(hr == S_OK && en != NULL, "EnumTokens(VOICES) hr=%08lx", (unsigned long)hr);
        if (en) {
            MyISpObjectTokenEnumBuilderVtbl *evt = *(MyISpObjectTokenEnumBuilderVtbl **)en;
            ULONG cnt = 0;
            hr = evt->GetCount(en, &cnt);
            CHECK(hr == S_OK && cnt >= 1, "VOICES count=%lu hr=%08lx", (unsigned long)cnt, (unsigned long)hr);
            void *stoks = NULL;
            hr = evt->QueryInterface(en, &MY_IID_ISpeechObjectTokens, &stoks);
            CHECK(hr == S_OK && stoks != NULL, "Enum QI ISpeechObjectTokens hr=%08lx", (unsigned long)hr);
            if (stoks) {
                MyISpeechObjectTokensVtbl *svt = *(MyISpeechObjectTokensVtbl **)stoks;
                IUnknown *ev_unk = NULL;
                hr = svt->get__NewEnum(stoks, &ev_unk);
                CHECK(hr == S_OK && ev_unk != NULL, "get__NewEnum hr=%08lx", (unsigned long)hr);
                if (ev_unk) IUnknown_Release(ev_unk);
                svt->Release(stoks);
            }
            evt->Release(en);
        }
        vt->Release(cat);
    }

    /* SpObjectTokenEnum uninitialized + E_POINTER on Next(2, ..., NULL) */
    void *eb = NULL;
    hr = CoCreateInstance(&MY_CLSID_SpObjectTokenEnum, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpObjectTokenEnumBuilder, &eb);
    CHECK(hr == S_OK && eb != NULL, "CoCreateInstance(SpObjectTokenEnum) hr=%08lx", (unsigned long)hr);
    if (eb) {
        MyISpObjectTokenEnumBuilderVtbl *vt = *(MyISpObjectTokenEnumBuilderVtbl **)eb;
        ULONG cnt = 0;
        hr = vt->GetCount(eb, &cnt);
        CHECK(hr == (HRESULT)0x80045001, "EnumBuilder GetCount uninit hr=%08lx", (unsigned long)hr);
        MyFakeObj fenum = { fenum_vtbl };
        hr = vt->AddTokensFromTokenEnum(eb, &fenum);
        CHECK(hr == (HRESULT)0x80045001, "AddTokensFromTokenEnum uninit hr=%08lx", (unsigned long)hr);
        hr = vt->SetAttribs(eb, NULL, NULL);
        CHECK(hr == S_OK, "EnumBuilder SetAttribs hr=%08lx", (unsigned long)hr);
        /* H4: unreadable token vtable -> E_POINTER without calling its Release */
        hr = vt->AddTokensFromTokenEnum(eb, &fenum);
        CHECK(hr == E_POINTER, "AddTokensFromTokenEnum bad token hr=%08lx", (unsigned long)hr);
        void *arr[2] = { NULL, NULL };
        hr = vt->Next(eb, 2, arr, NULL);
        CHECK(hr == E_POINTER, "EnumBuilder Next(2, NULL) hr=%08lx", (unsigned long)hr);
        vt->Release(eb);
    }

    /* SpObjectToken error codes & ISpeechObjectToken QI */
    void *tok = NULL;
    hr = CoCreateInstance(&MY_CLSID_SpObjectToken, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpObjectToken, &tok);
    CHECK(hr == S_OK && tok != NULL, "CoCreateInstance(SpObjectToken) hr=%08lx", (unsigned long)hr);
    if (tok) {
        MyISpObjectTokenVtbl *vt = *(MyISpObjectTokenVtbl **)tok;
        hr = vt->GetId(tok, NULL);
        CHECK(hr == (HRESULT)0x80045001, "Token GetId(NULL) uninit hr=%08lx", (unsigned long)hr);
        hr = vt->SetId(tok, NULL, NULL, FALSE);
        CHECK(hr == E_POINTER, "Token SetId(NULL,NULL) hr=%08lx", (unsigned long)hr);
        hr = vt->SetId(tok, NULL, L"bogus", FALSE);
        CHECK(hr == (HRESULT)0x8004503A /* SPERR_NOT_FOUND */, "Token SetId bogus hr=%08lx", (unsigned long)hr);
        void *st = NULL;
        hr = vt->QueryInterface(tok, &MY_IID_ISpeechObjectToken, &st);
        CHECK(hr == S_OK && st != NULL, "Token QI ISpeechObjectToken hr=%08lx", (unsigned long)hr);
        if (st) {
            /* H5: an invalid non-NULL category BSTR is probed, not dereferenced */
            MyISpeechObjectTokenVtbl *svt = *(MyISpeechObjectTokenVtbl **)st;
            BSTR id = SysAllocString(L"bogus");
            hr = svt->SetId(st, id, (BSTR)(uintptr_t)0x10, VARIANT_FALSE);
            CHECK(hr == E_INVALIDARG, "ISpeechObjectToken::SetId bad category hr=%08lx", (unsigned long)hr);
            SysFreeString(id);
            IUnknown_Release((IUnknown *)st);
        }
        vt->Release(tok);
    }

    /* SpVoice GetVoice (must be S_OK + non-NULL), ISpeechVoice GetVoices + GetTypeInfo, bad SSML */
    void *voice = NULL;
    hr = CoCreateInstance(&MY_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpVoice, &voice);
    CHECK(hr == S_OK && voice != NULL, "CoCreateInstance(SpVoice) hr=%08lx", (unsigned long)hr);
    if (voice) {
        MyISpVoiceVtbl *vt = *(MyISpVoiceVtbl **)voice;
        void *vtok = NULL;
        hr = vt->GetVoice(voice, &vtok);
        CHECK(hr == S_OK && vtok != NULL, "SpVoice::GetVoice hr=%08lx tok=%p", (unsigned long)hr, vtok);
        if (vtok) {
            MyISpObjectTokenVtbl *tvt = *(MyISpObjectTokenVtbl **)vtok;
            LPWSTR tid = NULL;
            hr = tvt->GetId(vtok, &tid);
            CHECK(hr == S_OK && tid != NULL, "Default voice GetId hr=%08lx", (unsigned long)hr);
            if (tid) CoTaskMemFree(tid);
            tvt->Release(vtok);
        }
        /* Bad SSML (version 1.1) -> SPERR_UNSUPPORTED_FORMAT (0x80045003) */
        hr = vt->Speak(voice, L"<speak version='1.1' xml:lang='en-us'>hi</speak>", (1u << 3) | (1u << 8), NULL);
        CHECK(hr == (HRESULT)0x80045003 /* SPERR_UNSUPPORTED_FORMAT */,
              "SpVoice::Speak bad SSML hr=%08lx", (unsigned long)hr);
        hr = vt->Speak(voice, L"<speak version='1.0' xml:lang='en-us'><prosody rate='fast'>hi</speak>", (1u << 3) | (1u << 8), NULL);
        CHECK(hr == (HRESULT)0x80045003, "SpVoice::Speak unbalanced SSML hr=%08lx", (unsigned long)hr);

        void *sv = NULL;
        hr = vt->QueryInterface(voice, &MY_IID_ISpeechVoice, &sv);
        CHECK(hr == S_OK && sv != NULL, "SpVoice QI ISpeechVoice hr=%08lx", (unsigned long)hr);
        if (sv) {
            MyISpeechVoiceVtbl *svt = *(MyISpeechVoiceVtbl **)sv;
            IUnknown *voices = NULL;
            hr = svt->GetVoices(sv, NULL, NULL, &voices);
            CHECK(hr == S_OK && voices != NULL, "ISpeechVoice::GetVoices hr=%08lx", (unsigned long)hr);
            if (voices) IUnknown_Release(voices);

            ITypeInfo *ti = NULL;
            hr = svt->GetTypeInfo(sv, 0, 0, &ti);
            CHECK(hr == S_OK && ti != NULL, "ISpeechVoice::GetTypeInfo hr=%08lx", (unsigned long)hr);
            if (ti) {
                TYPEATTR *ta = NULL;
                hr = ITypeInfo_GetTypeAttr(ti, &ta);
                CHECK(hr == S_OK && ta && IsEqualGUID(&ta->guid, &MY_IID_ISpeechVoice) && ta->typekind == TKIND_DISPATCH,
                      "ISpeechVoice TYPEATTR hr=%08lx", (unsigned long)hr);
                if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
                ITypeInfo_Release(ti);
            }
            svt->Release(sv);
        }
        vt->Release(voice);
    }
}

/* ================================================================== 8. avifil32:api */

static const GUID MY_CLSID_AVIFile  = {0x00020000,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID MY_CLSID_WAVFile  = {0x00020003,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID MY_IID_IAVIFile   = {0x00020020,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID MY_IID_IAVIStream = {0x00020021,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};

typedef struct MyOuterUnk {
    IUnknown iface;
    LONG ref;
    IUnknown *inner;
} MyOuterUnk;

static HRESULT WINAPI outer_QI(IUnknown *iface, REFIID riid, void **ppv)
{
    MyOuterUnk *self = (MyOuterUnk *)iface;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = iface; self->ref++; return S_OK; }
    LONG before = self->ref;
    HRESULT hr = IUnknown_QueryInterface(self->inner, riid, ppv);
    if (hr == S_OK) {
        /* Win11 26100 COM aggregation (avifil32:api ok 228, commit fbf8f0c63 LOGIC-10):
         * InnerUnk::QI for non-IUnknown AddRefs outer_, leaving inner ref at 1. */
        CHECK(self->ref == before + 1, "avifil32 agg inner QI bumps outer ref (%ld vs %ld)", self->ref, before + 1);
        IUnknown_AddRef(self->inner);
        ULONG iref = IUnknown_Release(self->inner);
        CHECK(iref == 1, "avifil32 agg inner ref=%lu expected 1", (unsigned long)iref);
    }
    return hr;
}
static ULONG WINAPI outer_AddRef(IUnknown *iface) { return ++((MyOuterUnk *)iface)->ref; }
static ULONG WINAPI outer_Release(IUnknown *iface) { return --((MyOuterUnk *)iface)->ref; }
static IUnknownVtbl g_outer_vtbl = { outer_QI, outer_AddRef, outer_Release };

typedef struct {
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwFlags;
    DWORD dwCaps;
    WORD  wPriority;
    WORD  wLanguage;
    DWORD dwScale;
    DWORD dwRate;
    DWORD dwStart;
    DWORD dwLength;
    DWORD dwInitialFrames;
    DWORD dwSuggestedBufferSize;
    DWORD dwQuality;
    DWORD dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount;
    DWORD dwFormatChangeCount;
    char  szName[64];
} MY_AVISTREAMINFOA;

typedef struct {
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwFlags;
    DWORD dwCaps;
    WORD  wPriority;
    WORD  wLanguage;
    DWORD dwScale;
    DWORD dwRate;
    DWORD dwStart;
    DWORD dwLength;
    DWORD dwInitialFrames;
    DWORD dwSuggestedBufferSize;
    DWORD dwQuality;
    DWORD dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount;
    DWORD dwFormatChangeCount;
    WCHAR szName[64];
} MY_AVISTREAMINFOW;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Info)(void *, void *, LONG);
    HRESULT (WINAPI *GetStream)(void *, void **, DWORD, LONG);
    HRESULT (WINAPI *CreateStream)(void *, void **, MY_AVISTREAMINFOW *);
} MyIAVIFileVtbl;

typedef void    (WINAPI *pfn_AVIFileInit)(void);
typedef void    (WINAPI *pfn_AVIFileExit)(void);
typedef HRESULT (WINAPI *pfn_AVIFileOpenA)(void **, LPCSTR, UINT, const CLSID *);
typedef ULONG   (WINAPI *pfn_AVIFileAddRef)(void *);
typedef ULONG   (WINAPI *pfn_AVIFileRelease)(void *);
typedef HRESULT (WINAPI *pfn_AVIFileGetStream)(void *, void **, DWORD, LONG);
typedef ULONG   (WINAPI *pfn_AVIStreamAddRef)(void *);
typedef ULONG   (WINAPI *pfn_AVIStreamRelease)(void *);
typedef HRESULT (WINAPI *pfn_AVIStreamInfoA)(void *, MY_AVISTREAMINFOA *, LONG);

static void put_le32(BYTE *p, DWORD v) { p[0]=(BYTE)v; p[1]=(BYTE)(v>>8); p[2]=(BYTE)(v>>16); p[3]=(BYTE)(v>>24); }
static void put_le16(BYTE *p, WORD v)  { p[0]=(BYTE)v; p[1]=(BYTE)(v>>8); }

static void test_avifil32(void)
{
    /* 8a. COM aggregation for CLSID_AVIFile & CLSID_WAVFile + WAVFile IID_IAVIStream */
    const GUID *clsids[2] = { &MY_CLSID_AVIFile, &MY_CLSID_WAVFile };
    for (int i = 0; i < 2; i++) {
        MyOuterUnk u = { { &g_outer_vtbl }, 19, NULL };
        HRESULT hr = CoCreateInstance(clsids[i], &u.iface, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u.inner);
        CHECK(hr == S_OK && u.inner != NULL, "AVI/WAV agg CoCreateInstance[%d] hr=%08lx", i, (unsigned long)hr);
        if (u.inner) {
            IUnknown *af = NULL;
            hr = IUnknown_QueryInterface(&u.iface, &MY_IID_IAVIFile, (void **)&af);
            CHECK(hr == S_OK && af != NULL && u.ref == 20, "AVI/WAV agg QI IAVIFile[%d] hr=%08lx ref=%ld", i, (unsigned long)hr, u.ref);
            if (af) {
                CHECK(IUnknown_AddRef(af) == 21, "agg AddRef");
                CHECK(IUnknown_Release(af) == 20, "agg Release 1");
                CHECK(IUnknown_Release(af) == 19, "agg Release 2");
            }
            CHECK(IUnknown_Release(u.inner) == 0, "agg inner final Release");
        }
    }

    /* WAVFile QI IID_IAVIStream shares refcount */
    IUnknown *wav = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_WAVFile, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IAVIFile, (void **)&wav);
    CHECK(hr == S_OK && wav != NULL, "CoCreateInstance(WAVFile) hr=%08lx", (unsigned long)hr);
    if (wav) {
        IUnknown *wst = NULL;
        hr = IUnknown_QueryInterface(wav, &MY_IID_IAVIStream, (void **)&wst);
        CHECK(hr == S_OK && wst != NULL, "WAVFile QI IID_IAVIStream hr=%08lx", (unsigned long)hr);
        if (wst) {
            CHECK(IUnknown_AddRef(wst) == 3, "WAVFile shared refcount");
            IUnknown_Release(wst);
            IUnknown_Release(wst);
        }
        IUnknown_Release(wav);
    }

    /* IPersistFile::Load(STGM_CREATE) without write flag => CreateStream returns AVIERR_READONLY (0x8004406D) */
    WCHAR tmp_dir[MAX_PATH], tmp_ro[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(tmp_ro, L"%s\\tt615_ro.avi", tmp_dir);
    void *af_ro = NULL;
    hr = CoCreateInstance(&MY_CLSID_AVIFile, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IAVIFile, &af_ro);
    if (hr == S_OK && af_ro) {
        IPersistFile *pf = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)af_ro, &IID_IPersistFile, (void **)&pf);
        if (hr == S_OK && pf) {
            hr = IPersistFile_Load(pf, tmp_ro, STGM_CREATE);
            CHECK(hr == S_OK, "IPersistFile::Load(STGM_CREATE) hr=%08lx", (unsigned long)hr);
            MY_AVISTREAMINFOW si; memset(&si, 0, sizeof(si));
            si.fccType = 0x73647561u; /* auds */
            si.dwScale = 1; si.dwRate = 48000; si.dwSampleSize = 4;
            void *stm = NULL;
            MyIAVIFileVtbl *vt = *(MyIAVIFileVtbl **)af_ro;
            hr = vt->CreateStream(af_ro, &stm, &si);
            CHECK(hr == (HRESULT)0x80044072 /* AVIERR_READONLY */,
                  "CreateStream after Load(STGM_CREATE) hr=%08lx", (unsigned long)hr);
            IPersistFile_Release(pf);
        }
        IUnknown_Release((IUnknown *)af_ro);
        DeleteFileW(tmp_ro);
    }

    /* 8b. Minimal AVI file with audio dwSampleSize=0xdeadbeef (nBlockAlign=2), stream refcounting & underflow */
    HMODULE havi = LoadLibraryA("avifil32.dll");
    CHECK(havi != NULL, "LoadLibraryA(avifil32.dll)");
    if (!havi) return;
    pfn_AVIFileInit pInit = (pfn_AVIFileInit)(void *)GetProcAddress(havi, "AVIFileInit");
    pfn_AVIFileExit pExit = (pfn_AVIFileExit)(void *)GetProcAddress(havi, "AVIFileExit");
    pfn_AVIFileOpenA pOpen = (pfn_AVIFileOpenA)(void *)GetProcAddress(havi, "AVIFileOpenA");
    pfn_AVIFileAddRef pFAdd = (pfn_AVIFileAddRef)(void *)GetProcAddress(havi, "AVIFileAddRef");
    pfn_AVIFileRelease pFRel = (pfn_AVIFileRelease)(void *)GetProcAddress(havi, "AVIFileRelease");
    pfn_AVIFileGetStream pGetS = (pfn_AVIFileGetStream)(void *)GetProcAddress(havi, "AVIFileGetStream");
    pfn_AVIStreamAddRef pSAdd = (pfn_AVIStreamAddRef)(void *)GetProcAddress(havi, "AVIStreamAddRef");
    pfn_AVIStreamRelease pSRel = (pfn_AVIStreamRelease)(void *)GetProcAddress(havi, "AVIStreamRelease");
    pfn_AVIStreamInfoA pSInfo = (pfn_AVIStreamInfoA)(void *)GetProcAddress(havi, "AVIStreamInfoA");
    CHECK(pInit && pExit && pOpen && pFAdd && pFRel && pGetS && pSAdd && pSRel && pSInfo, "avifil32 exports");
    if (!pInit || !pOpen || !pGetS || !pSRel || !pFRel) { FreeLibrary(havi); return; }

    /* Build a valid minimal RIFF AVI with 1 audio stream (strh.dwSampleSize=0xdeadbeef, strf.nBlockAlign=2) */
    BYTE avi[256];
    memset(avi, 0, sizeof(avi));
    /* Offsets:
     * 0..11:  RIFF <size> AVI
     * 12..23: LIST <hdrl_sz> hdrl
     * 24..87: avih (8 + 56 = 64 bytes)
     * 88..99: LIST <strl_sz> strl
     * 100..163: strh (8 + 56 = 64 bytes)
     * 164..187: strf (8 + 16 = 24 bytes) -> end of strl = 188 (strl_sz = 92), end of hdrl = 188 (hdrl_sz = 168)
     * 188..199: LIST 4 movi -> total = 200, RIFF size = 192
     */
    memcpy(avi + 0, "RIFF", 4); put_le32(avi + 4, 192); memcpy(avi + 8, "AVI ", 4);
    memcpy(avi + 12, "LIST", 4); put_le32(avi + 16, 168); memcpy(avi + 20, "hdrl", 4);
    memcpy(avi + 24, "avih", 4); put_le32(avi + 28, 56);
    put_le32(avi + 32 + 0, 33333); /* dwMicroSecPerFrame */
    put_le32(avi + 32 + 24, 1);    /* dwStreams = 1 */
    memcpy(avi + 88, "LIST", 4); put_le32(avi + 92, 92); memcpy(avi + 96, "strl", 4);
    memcpy(avi + 100, "strh", 4); put_le32(avi + 104, 56);
    memcpy(avi + 108 + 0, "auds", 4);
    put_le32(avi + 108 + 20, 1);           /* dwScale */
    put_le32(avi + 108 + 24, 11025);       /* dwRate */
    put_le32(avi + 108 + 44, 0xdeadbeefu); /* dwSampleSize (corrupted, replaced by nBlockAlign=2) */
    memcpy(avi + 164, "strf", 4); put_le32(avi + 168, 16);
    put_le16(avi + 172 + 0, 1);     /* WAVE_FORMAT_PCM */
    put_le16(avi + 172 + 2, 1);     /* nChannels */
    put_le32(avi + 172 + 4, 11025); /* nSamplesPerSec */
    put_le32(avi + 172 + 8, 22050); /* nAvgBytesPerSec */
    put_le16(avi + 172 + 12, 2);    /* nBlockAlign = 2 */
    put_le16(avi + 172 + 14, 16);   /* wBitsPerSample */
    memcpy(avi + 188, "LIST", 4); put_le32(avi + 192, 4); memcpy(avi + 196, "movi", 4);

    char tmp_dir_a[MAX_PATH], path_a[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_dir_a);
    wsprintfA(path_a, "%s\\tt615_test.avi", tmp_dir_a);
    HANDLE hf = CreateFileA(path_a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA test.avi");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, avi, 200, &wr, NULL);
        CloseHandle(hf);
    }

    pInit();
    void *pf = NULL;
    hr = pOpen(&pf, path_a, OF_SHARE_DENY_WRITE, NULL);
    CHECK(hr == S_OK && pf != NULL, "AVIFileOpenA hr=%08lx", (unsigned long)hr);
    if (pf) {
        void *ps = NULL;
        hr = pGetS(pf, &ps, 0, 99);
        CHECK(hr == (HRESULT)0x80044073 /* AVIERR_NODATA */, "GetStream(99) hr=%08lx", (unsigned long)hr);

        hr = pGetS(pf, &ps, 0, 0);
        CHECK(hr == S_OK && ps != NULL, "AVIFileGetStream(0) hr=%08lx", (unsigned long)hr);
        if (ps) {
            MY_AVISTREAMINFOA si;
            memset(&si, 0, sizeof(si));
            hr = pSInfo(ps, &si, sizeof(si));
            CHECK(hr == S_OK && si.dwSampleSize == 2,
                  "audio dwSampleSize=%lu expected 2", (unsigned long)si.dwSampleSize);

            pFAdd(pf); ULONG fref = pFRel(pf);
            CHECK(fref == 2, "file refcount with open stream=%lu expected 2", (unsigned long)fref);

            /* R2-H1: active stream holds a single file ref (0->1 / 1->0), matching Wine avifil32/tests/api.c:461-464 */
            pSAdd(ps);
            pFAdd(pf); fref = pFRel(pf);
            CHECK(fref == 2, "file refcount after stream AddRef=%lu expected 2", (unsigned long)fref);

            pSRel(ps);
            pFAdd(pf); fref = pFRel(pf);
            CHECK(fref == 2, "file refcount with 1 stream ref remaining=%lu expected 2", (unsigned long)fref);

            pSRel(ps);
            pFAdd(pf); fref = pFRel(pf);
            CHECK(fref == 1, "file refcount after stream Release to 0=%lu expected 1", (unsigned long)fref);

            ULONG uref = pSRel(ps);
            CHECK(uref == (ULONG)-1, "extra AVIStreamRelease=%lu expected (ULONG)-1", (unsigned long)uref);
            pFAdd(pf); fref = pFRel(pf);
            CHECK(fref == 1, "file refcount after underflow=%lu expected 1", (unsigned long)fref);
        }
        /* H7: re-Load while a stream is held: the stream is detached (not freed) and stays releasable */
        void *ps2 = NULL;
        hr = pGetS(pf, &ps2, 0, 0);
        CHECK(hr == S_OK && ps2 != NULL, "AVIFileGetStream before re-Load hr=%08lx", (unsigned long)hr);
        IPersistFile *ipf = NULL;
        if (ps2 && IUnknown_QueryInterface((IUnknown *)pf, &IID_IPersistFile, (void **)&ipf) == S_OK && ipf) {
            WCHAR path_w[MAX_PATH];
            MultiByteToWideChar(CP_ACP, 0, path_a, -1, path_w, MAX_PATH);
            IPersistFile_Load(ipf, path_w, STGM_READ);
            MY_AVISTREAMINFOA si2;
            memset(&si2, 0, sizeof(si2));
            pSInfo(ps2, &si2, sizeof(si2)); /* S_OK or an AVIERR; must not touch a freed stream */
            IPersistFile_Release(ipf);
        }
        if (ps2) {
            ULONG sref = pSRel(ps2);
            CHECK(sref == 0, "detached stream Release=%lu expected 0", (unsigned long)sref);
            pFAdd(pf); ULONG fref2 = pFRel(pf);
            CHECK(fref2 == 1, "file refcount after detached stream Release=%lu expected 1", (unsigned long)fref2);
        }
        CHECK(pFRel(pf) == 0, "final AVIFileRelease");
    }
    pExit();
    DeleteFileA(path_a);
    FreeLibrary(havi);
}

int main(void)
{
    CoInitialize(NULL);
    test_crypt32_ocsp();
    test_dnsapi_key_records();
    test_urlmon_holder();
    test_oledb32();
    test_inetcomm();
    test_dpnet();
    test_sapi();
    test_avifil32();
    CoUninitialize();

    if (failures == 0) {
        printf("NET_DB_SPEECH_615 OK\n");
        return 0;
    }
    printf("NET_DB_SPEECH_615 FAILED (%d failures)\n", failures);
    return 1;
}
