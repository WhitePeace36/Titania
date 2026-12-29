/*
 * test_h44_p1_scw_cxml_cat_1440: Bug Hunt 44 P1/P2 regression tests for cryptxml & wintrust_cat:
 *   1. H44-SCW-02 (i386 < 2 GiB guest pointers): CryptXml* (DocContext, Signature, Reference,
 *      Object, KeyInfo, transforms, strings, blobs) & CryptCAT* (Store, Member, IndirectData,
 *      Attr, CatAttr, SortedMemberInfo, CDF, CDF tag).
 *   2. H44-SCW-04: CryptXmlAddObject rollback when *ppObject is read-only.
 *   3. H44-SCW-03 & H44-SCW-07: CryptCATAdminCalcHashFromFileHandle{,2} upfront FILE_READ_DATA
 *      check (write-only & metadata-only handles -> ERROR_ACCESS_DENIED even on size query)
 *      and RO out/len safety.
 *   4. H44-SCW-08: errno preservation across wintrust_cat APIs (strictly off guest callbacks).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

static void check_guest_ptr(const void *p, const char *what)
{
    CHECK(p != NULL, "%s is NULL", what);
#if !defined(_WIN64)
    if (p) {
        uintptr_t addr = (uintptr_t)p;
        CHECK(addr < 0x7FFEFFFFu, "%s = 0x%08lx exceeds 2 GiB non-LAA i386 limit",
              what, (unsigned long)addr);
    }
#endif
}

/* ---- Minimal cryptxml ABI structs ---- */
typedef void *HCRYPTXML_;

typedef struct {
    DWORD dwCharset;
    ULONG cbData;
    BYTE *pbData;
} CRYPT_XML_BLOB_;

typedef struct {
    ULONG cbData;
    BYTE *pbData;
} CRYPT_XML_DATA_BLOB_;

typedef struct {
    ULONG cbSize;
    const WCHAR *wszAlgorithm;
    CRYPT_XML_BLOB_ Encoded;
} CRYPT_XML_ALGORITHM_;

typedef struct {
    const WCHAR *wszIssuer;
    const WCHAR *wszSerial;
} CRYPT_XML_ISSUER_SERIAL_;

typedef struct {
    DWORD dwType;
    union {
        CRYPT_XML_ISSUER_SERIAL_ IssuerSerial;
        CRYPT_XML_DATA_BLOB_ SKI;
        const WCHAR *wszSubjectName;
        CRYPT_XML_DATA_BLOB_ Certificate;
        CRYPT_XML_DATA_BLOB_ CRL;
        CRYPT_XML_BLOB_ Custom;
    };
} CRYPT_XML_X509DATA_ITEM_;

typedef struct {
    UINT cX509Data;
    CRYPT_XML_X509DATA_ITEM_ *rgX509Data;
} CRYPT_XML_X509DATA_;

typedef struct {
    DWORD dwType;
    union {
        const WCHAR *wszKeyName;
        BYTE keyValuePad[sizeof(void *) == 8 ? 120 : 60];
        CRYPT_XML_BLOB_ RetrievalMethod;
        CRYPT_XML_X509DATA_ X509Data;
        CRYPT_XML_BLOB_ Custom;
    };
} CRYPT_XML_KEY_INFO_ITEM_;

typedef struct {
    ULONG cbSize;
    const WCHAR *wszId;
    UINT cKeyInfo;
    CRYPT_XML_KEY_INFO_ITEM_ *rgKeyInfo;
    void *hVerifyKey;
} CRYPT_XML_KEY_INFO_;

typedef struct {
    ULONG cbSize;
    HCRYPTXML_ hReference;
    const WCHAR *wszId;
    const WCHAR *wszUri;
    const WCHAR *wszType;
    CRYPT_XML_ALGORITHM_ DigestMethod;
    CRYPT_XML_DATA_BLOB_ DigestValue;
    ULONG cTransform;
    CRYPT_XML_ALGORITHM_ *rgTransform;
} CRYPT_XML_REFERENCE_;

typedef struct {
    ULONG cReference;
    CRYPT_XML_REFERENCE_ **rgpReference;
} CRYPT_XML_REFERENCES_;

typedef struct {
    ULONG cbSize;
    HCRYPTXML_ hObject;
    const WCHAR *wszId;
    const WCHAR *wszMimeType;
    const WCHAR *wszEncoding;
    CRYPT_XML_REFERENCES_ Manifest;
    CRYPT_XML_BLOB_ Encoded;
} CRYPT_XML_OBJECT_;

typedef struct {
    ULONG cbSize;
    const WCHAR *wszId;
    CRYPT_XML_ALGORITHM_ Canonicalization;
    CRYPT_XML_ALGORITHM_ SignatureMethod;
    ULONG cReference;
    CRYPT_XML_REFERENCE_ **rgpReference;
    CRYPT_XML_BLOB_ Encoded;
} CRYPT_XML_SIGNED_INFO_;

typedef struct {
    ULONG cbSize;
    HCRYPTXML_ hSignature;
    const WCHAR *wszId;
    CRYPT_XML_SIGNED_INFO_ SignedInfo;
    CRYPT_XML_DATA_BLOB_ SignatureValue;
    CRYPT_XML_KEY_INFO_ *pKeyInfo;
    ULONG cObject;
    CRYPT_XML_OBJECT_ **rgpObject;
} CRYPT_XML_SIGNATURE_;

typedef struct {
    ULONG cbSize;
    HCRYPTXML_ hDocCtxt;
    void *pTransformsConfig;
    ULONG cSignature;
    CRYPT_XML_SIGNATURE_ **rgpSignature;
} CRYPT_XML_DOC_CTXT_;

typedef HRESULT (WINAPI *PFN_READ_)(void *, BYTE *, ULONG, ULONG *);
typedef HRESULT (WINAPI *PFN_CLOSE_)(void *);
typedef struct {
    void *pvCallbackState;
    ULONG cbBufferSize;
    PFN_READ_ pfnRead;
    PFN_CLOSE_ pfnClose;
} CRYPT_XML_DATA_PROVIDER_;

typedef HRESULT (WINAPI *pCryptXmlOpenToDecode)(const void *, DWORD, const void *, ULONG, const CRYPT_XML_BLOB_ *, HCRYPTXML_ *);
typedef HRESULT (WINAPI *pCryptXmlOpenToEncode)(const void *, DWORD, const WCHAR *, const void *, ULONG, const CRYPT_XML_BLOB_ *, HCRYPTXML_ *);
typedef HRESULT (WINAPI *pCryptXmlClose)(HCRYPTXML_);
typedef HRESULT (WINAPI *pCryptXmlGetDocContext)(HCRYPTXML_, const CRYPT_XML_DOC_CTXT_ **);
typedef HRESULT (WINAPI *pCryptXmlGetSignature)(HCRYPTXML_, const CRYPT_XML_SIGNATURE_ **);
typedef HRESULT (WINAPI *pCryptXmlGetReference)(HCRYPTXML_, const CRYPT_XML_REFERENCE_ **);
typedef HRESULT (WINAPI *pCryptXmlAddObject)(HCRYPTXML_, DWORD, const void *, ULONG, const CRYPT_XML_BLOB_ *, const CRYPT_XML_OBJECT_ **);
typedef HRESULT (WINAPI *pCryptXmlCreateReference)(HCRYPTXML_, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const CRYPT_XML_ALGORITHM_ *, ULONG, const CRYPT_XML_ALGORITHM_ *, HCRYPTXML_ *);
typedef HRESULT (WINAPI *pCryptXmlDigestReference)(HCRYPTXML_, DWORD, CRYPT_XML_DATA_PROVIDER_ *);
typedef HRESULT (WINAPI *pCryptXmlSetHMACSecret)(HCRYPTXML_, const BYTE *, ULONG);
typedef HRESULT (WINAPI *pCryptXmlSign)(HCRYPTXML_, ULONG_PTR, DWORD, DWORD, DWORD, const void *, const CRYPT_XML_ALGORITHM_ *, const CRYPT_XML_ALGORITHM_ *);

/* ---- Minimal wintrust catalog ABI structs ---- */
#pragma pack(push, 8)
typedef struct {
    DWORD cbData;
    BYTE *pbData;
} CAT_BLOB_;

typedef struct {
    char *pszObjId;
    CAT_BLOB_ Parameters;
} CAT_ALGID_;

typedef struct {
    struct { char *pszObjId; CAT_BLOB_ Value; } Data;
    CAT_ALGID_ DigestAlgorithm;
    CAT_BLOB_ Digest;
} SIP_INDIRECT_DATA_;

typedef struct {
    DWORD cbStruct;
    WCHAR *pwszReferenceTag;
    DWORD dwAttrTypeAndAction;
    DWORD cbValue;
    BYTE *pbValue;
    DWORD dwReserved;
} CRYPTCATATTRIBUTE_;

typedef struct {
    DWORD cbStruct;
    WCHAR *pwszReferenceTag;
    WCHAR *pwszFileName;
    GUID gSubjectType;
    DWORD fdwMemberFlags;
    SIP_INDIRECT_DATA_ *pIndirectData;
    DWORD dwCertVersion;
    DWORD dwReserved;
    HANDLE hReserved;
    CAT_BLOB_ sEncodedIndirectData;
    CAT_BLOB_ sEncodedMemberInfo;
} CRYPTCATMEMBER_;

typedef struct {
    DWORD cbStruct;
    DWORD dwPublicVersion;
    WCHAR *pwszP7File;
    ULONG_PTR hProv;
    DWORD dwEncodingType;
    DWORD fdwStoreFlags;
    HANDLE hReserved;
    HANDLE hAttrs;
    void *hCryptMsg;
    HANDLE hSorted;
} CRYPTCATSTORE_;

typedef struct {
    DWORD cbStruct;
    HANDLE hFile;
    DWORD dwCurFilePos;
    DWORD dwLastMemberOffset;
    BOOL fEOF;
    WCHAR *pwszResultDir;
    HANDLE hCATStore;
} CRYPTCATCDF_;
#pragma pack(pop)

typedef void (WINAPI *PFN_CDF_ERR_)(DWORD, DWORD, WCHAR *);

typedef BOOL (WINAPI *pCryptCATAdminAcquireContext)(HANDLE *, const GUID *, DWORD);
typedef BOOL (WINAPI *pCryptCATAdminAcquireContext2)(HANDLE *, const GUID *, const WCHAR *, const void *, DWORD);
typedef BOOL (WINAPI *pCryptCATAdminReleaseContext)(HANDLE, DWORD);
typedef BOOL (WINAPI *pCryptCATAdminCalcHashFromFileHandle)(HANDLE, DWORD *, BYTE *, DWORD);
typedef BOOL (WINAPI *pCryptCATAdminCalcHashFromFileHandle2)(HANDLE, HANDLE, DWORD *, BYTE *, DWORD);
typedef HANDLE (WINAPI *pCryptCATAdminEnumCatalogFromHash)(HANDLE, BYTE *, DWORD, DWORD, HANDLE *);
typedef BOOL (WINAPI *pIsCatalogFile)(HANDLE, WCHAR *);
typedef HANDLE (WINAPI *pCryptCATOpen)(WCHAR *, DWORD, ULONG_PTR, DWORD, DWORD);
typedef BOOL (WINAPI *pCryptCATClose)(HANDLE);
typedef BOOL (WINAPI *pCryptCATPersistStore)(HANDLE);
typedef CRYPTCATSTORE_ *(WINAPI *pCryptCATStoreFromHandle)(HANDLE);
typedef HANDLE (WINAPI *pCryptCATHandleFromStore)(CRYPTCATSTORE_ *);
typedef CRYPTCATMEMBER_ *(WINAPI *pCryptCATPutMemberInfo)(HANDLE, WCHAR *, WCHAR *, GUID *, DWORD, DWORD, BYTE *);
typedef CRYPTCATATTRIBUTE_ *(WINAPI *pCryptCATPutAttrInfo)(HANDLE, CRYPTCATMEMBER_ *, WCHAR *, DWORD, DWORD, BYTE *);
typedef CRYPTCATATTRIBUTE_ *(WINAPI *pCryptCATPutCatAttrInfo)(HANDLE, WCHAR *, DWORD, DWORD, BYTE *);
typedef CRYPTCATMEMBER_ *(WINAPI *pCryptCATEnumerateMember)(HANDLE, CRYPTCATMEMBER_ *);
typedef CRYPTCATMEMBER_ *(WINAPI *pCryptCATGetMemberInfo)(HANDLE, WCHAR *);
typedef CRYPTCATATTRIBUTE_ *(WINAPI *pCryptCATEnumerateAttr)(HANDLE, CRYPTCATMEMBER_ *, CRYPTCATATTRIBUTE_ *);
typedef CRYPTCATATTRIBUTE_ *(WINAPI *pCryptCATGetAttrInfo)(HANDLE, CRYPTCATMEMBER_ *, WCHAR *);
typedef CRYPTCATATTRIBUTE_ *(WINAPI *pCryptCATEnumerateCatAttr)(HANDLE, CRYPTCATATTRIBUTE_ *);
typedef CRYPTCATATTRIBUTE_ *(WINAPI *pCryptCATGetCatAttrInfo)(HANDLE, WCHAR *);
typedef CRYPTCATMEMBER_ *(WINAPI *pCryptCATAllocSortedMemberInfo)(HANDLE, WCHAR *);
typedef void (WINAPI *pCryptCATFreeSortedMemberInfo)(HANDLE, CRYPTCATMEMBER_ *);
typedef CRYPTCATCDF_ *(WINAPI *pCryptCATCDFOpen)(WCHAR *, PFN_CDF_ERR_);
typedef BOOL (WINAPI *pCryptCATCDFClose)(CRYPTCATCDF_ *);
typedef CRYPTCATATTRIBUTE_ *(WINAPI *pCryptCATCDFEnumCatAttributes)(CRYPTCATCDF_ *, CRYPTCATATTRIBUTE_ *, PFN_CDF_ERR_);
typedef WCHAR *(WINAPI *pCryptCATCDFEnumMembersByCDFTag)(CRYPTCATCDF_ *, WCHAR *, PFN_CDF_ERR_, CRYPTCATMEMBER_ **);
typedef CRYPTCATATTRIBUTE_ *(WINAPI *pCryptCATCDFEnumAttributes)(CRYPTCATCDF_ *, CRYPTCATMEMBER_ *, CRYPTCATATTRIBUTE_ *, PFN_CDF_ERR_);

/* ---- Data provider for CryptXmlDigestReference ---- */
typedef struct {
    const BYTE *data;
    ULONG len;
    ULONG pos;
} MemProviderState;

static HRESULT WINAPI mem_dp_read(void *st_v, BYTE *buf, ULONG cb, ULONG *got)
{
    MemProviderState *st = (MemProviderState *)st_v;
    ULONG rem = st->len - st->pos;
    if (rem == 0) { *got = 0; return S_FALSE; }
    ULONG take = rem < cb ? rem : cb;
    memcpy(buf, st->data + st->pos, take);
    st->pos += take;
    *got = take;
    return S_OK;
}

static void test_cryptxml(void)
{
    HMODULE hmod = LoadLibraryA("cryptxml.dll");
    CHECK(hmod != NULL, "LoadLibraryA(cryptxml.dll) failed (%lu)", GetLastError());
    if (!hmod) return;

    pCryptXmlOpenToDecode    fnOpenDec  = (pCryptXmlOpenToDecode)GetProcAddress(hmod, "CryptXmlOpenToDecode");
    pCryptXmlOpenToEncode    fnOpenEnc  = (pCryptXmlOpenToEncode)GetProcAddress(hmod, "CryptXmlOpenToEncode");
    pCryptXmlClose           fnClose    = (pCryptXmlClose)GetProcAddress(hmod, "CryptXmlClose");
    pCryptXmlGetDocContext   fnGetDoc   = (pCryptXmlGetDocContext)GetProcAddress(hmod, "CryptXmlGetDocContext");
    pCryptXmlGetSignature    fnGetSig   = (pCryptXmlGetSignature)GetProcAddress(hmod, "CryptXmlGetSignature");
    pCryptXmlGetReference    fnGetRef   = (pCryptXmlGetReference)GetProcAddress(hmod, "CryptXmlGetReference");
    pCryptXmlAddObject       fnAddObj   = (pCryptXmlAddObject)GetProcAddress(hmod, "CryptXmlAddObject");
    pCryptXmlCreateReference fnCreateRef= (pCryptXmlCreateReference)GetProcAddress(hmod, "CryptXmlCreateReference");
    pCryptXmlDigestReference fnDigRef   = (pCryptXmlDigestReference)GetProcAddress(hmod, "CryptXmlDigestReference");
    pCryptXmlSetHMACSecret   fnSetHmac  = (pCryptXmlSetHMACSecret)GetProcAddress(hmod, "CryptXmlSetHMACSecret");
    pCryptXmlSign            fnSign     = (pCryptXmlSign)GetProcAddress(hmod, "CryptXmlSign");

    CHECK(fnOpenDec && fnOpenEnc && fnClose && fnGetDoc && fnGetSig && fnGetRef &&
          fnAddObj && fnCreateRef && fnDigRef && fnSetHmac && fnSign,
          "cryptxml exports missing");
    if (!fnOpenDec || !fnOpenEnc || !fnClose || !fnGetDoc || !fnGetSig || !fnGetRef ||
        !fnAddObj || !fnCreateRef || !fnDigRef || !fnSetHmac || !fnSign) {
        FreeLibrary(hmod);
        return;
    }

    /* 1a. Encode graph pointers (< 2 GiB on i386) + CryptXmlAddObject RO *ppObject rollback */
    HCRYPTXML_ hsig = NULL;
    HRESULT hr = fnOpenEnc(NULL, 0, L"sig-enc-1", NULL, 0, NULL, &hsig);
    CHECK(hr == S_OK && hsig != NULL, "CryptXmlOpenToEncode hr=0x%08lx", (unsigned long)hr);

    CRYPT_XML_ALGORITHM_ dm = { sizeof(dm), L"http://www.w3.org/2001/04/xmlenc#sha256", {0, 0, NULL} };
    CRYPT_XML_ALGORITHM_ tf = { sizeof(tf), L"http://www.w3.org/TR/2001/REC-xml-c14n-20010315", {0, 0, NULL} };
    HCRYPTXML_ href = NULL;
    hr = fnCreateRef(hsig, 0, L"ref-1", L"http://example.com/item", L"http://example.com/type",
                     &dm, 1, &tf, &href);
    CHECK(hr == S_OK && href != NULL, "CryptXmlCreateReference hr=0x%08lx", (unsigned long)hr);

    const CRYPT_XML_REFERENCE_ *pref = NULL;
    hr = fnGetRef(href, &pref);
    CHECK(hr == S_OK && pref != NULL, "CryptXmlGetReference hr=0x%08lx", (unsigned long)hr);
    if (pref) {
        check_guest_ptr(pref, "enc pref");
        check_guest_ptr(pref->wszId, "enc pref->wszId");
        check_guest_ptr(pref->wszUri, "enc pref->wszUri");
        check_guest_ptr(pref->wszType, "enc pref->wszType");
        check_guest_ptr(pref->DigestMethod.wszAlgorithm, "enc pref->DigestMethod.wszAlgorithm");
        check_guest_ptr(pref->rgTransform, "enc pref->rgTransform");
        CHECK(pref->cTransform == 1, "enc pref->cTransform=%lu", (unsigned long)pref->cTransform);
        if (pref->rgTransform && pref->cTransform == 1)
            check_guest_ptr(pref->rgTransform[0].wszAlgorithm, "enc pref->rgTransform[0].wszAlgorithm");
    }

    const char *obj1_xml = "<Object xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"obj-1\" MimeType=\"text/plain\" Encoding=\"utf-8\">hello</Object>";
    CRYPT_XML_BLOB_ ob1 = { 1 /* UTF8 */, (ULONG)strlen(obj1_xml), (BYTE *)obj1_xml };
    const CRYPT_XML_OBJECT_ *pobj1 = NULL;
    hr = fnAddObj(hsig, 0, NULL, 0, &ob1, &pobj1);
    CHECK(hr == S_OK && pobj1 != NULL, "CryptXmlAddObject(1) hr=0x%08lx", (unsigned long)hr);
    if (pobj1) {
        check_guest_ptr(pobj1, "pobj1");
        check_guest_ptr(pobj1->wszId, "pobj1->wszId");
        check_guest_ptr(pobj1->wszMimeType, "pobj1->wszMimeType");
        check_guest_ptr(pobj1->wszEncoding, "pobj1->wszEncoding");
        check_guest_ptr(pobj1->Encoded.pbData, "pobj1->Encoded.pbData");
        CHECK(wcscmp(pobj1->wszId, L"obj-1") == 0, "pobj1->wszId mismatch");
    }

    /* RO *ppObject rollback test: must fail cleanly and NOT leave object #2 appended */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page failed");
    if (ro_page) {
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
        const char *obj2_xml = "<Object xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"obj-ro\">bad</Object>";
        CRYPT_XML_BLOB_ ob2 = { 1, (ULONG)strlen(obj2_xml), (BYTE *)obj2_xml };
        hr = fnAddObj(hsig, 0, NULL, 0, &ob2, (const CRYPT_XML_OBJECT_ **)ro_page);
        CHECK(FAILED(hr), "CryptXmlAddObject(RO ppObject) unexpectedly succeeded hr=0x%08lx", (unsigned long)hr);

        const CRYPT_XML_SIGNATURE_ *psig_chk = NULL;
        hr = fnGetSig(hsig, &psig_chk);
        CHECK(hr == S_OK && psig_chk != NULL, "CryptXmlGetSignature hr=0x%08lx", (unsigned long)hr);
        if (psig_chk) {
            check_guest_ptr(psig_chk, "enc psig");
            check_guest_ptr(psig_chk->wszId, "enc psig->wszId");
            check_guest_ptr(psig_chk->SignedInfo.rgpReference, "enc rgpReference");
            check_guest_ptr(psig_chk->rgpObject, "enc rgpObject");
            CHECK(psig_chk->cObject == 1, "CryptXmlAddObject RO rollback failed: cObject=%lu (expected 1)",
                  (unsigned long)psig_chk->cObject);
            if (psig_chk->cObject == 1 && psig_chk->rgpObject)
                CHECK(psig_chk->rgpObject[0] == pobj1, "rgpObject[0] != pobj1");
        }
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* Digest reference & HMAC sign, verify DigestValue & SignatureValue guest pointers */
    static const BYTE payload[] = "<root>data</root>";
    MemProviderState dps = { payload, (ULONG)(sizeof(payload) - 1), 0 };
    CRYPT_XML_DATA_PROVIDER_ dp = { &dps, 64, mem_dp_read, NULL };
    hr = fnDigRef(href, 1 /* CRYPT_XML_DIGEST_REFERENCE_DATA_TRANSFORMED */, &dp);
    CHECK(hr == S_OK, "CryptXmlDigestReference hr=0x%08lx", (unsigned long)hr);
    if (pref) {
        CHECK(pref->DigestValue.cbData == 32, "DigestValue.cbData=%lu", (unsigned long)pref->DigestValue.cbData);
        check_guest_ptr(pref->DigestValue.pbData, "enc pref->DigestValue.pbData");
    }

    static const BYTE secret[] = "super-secret-hmac-key-1440";
    hr = fnSetHmac(hsig, secret, (ULONG)(sizeof(secret) - 1));
    CHECK(hr == S_OK, "CryptXmlSetHMACSecret hr=0x%08lx", (unsigned long)hr);

    CRYPT_XML_ALGORITHM_ sm = { sizeof(sm), L"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", {0, 0, NULL} };
    CRYPT_XML_ALGORITHM_ cm = { sizeof(cm), L"http://www.w3.org/TR/2001/REC-xml-c14n-20010315", {0, 0, NULL} };
    hr = fnSign(hsig, 0, 0, 0, 0, NULL, &sm, &cm);
    CHECK(hr == S_OK, "CryptXmlSign hr=0x%08lx", (unsigned long)hr);

    const CRYPT_XML_SIGNATURE_ *psig = NULL;
    hr = fnGetSig(hsig, &psig);
    CHECK(hr == S_OK && psig != NULL, "CryptXmlGetSignature post-sign hr=0x%08lx", (unsigned long)hr);
    if (psig) {
        check_guest_ptr(psig->SignedInfo.Canonicalization.wszAlgorithm, "enc C14N wszAlgorithm");
        check_guest_ptr(psig->SignedInfo.SignatureMethod.wszAlgorithm, "enc SigMethod wszAlgorithm");
        check_guest_ptr(psig->SignatureValue.pbData, "enc SignatureValue.pbData");
    }
    CHECK(fnClose(hsig) == S_OK, "CryptXmlClose(encode) failed");

    /* 1b. Decode flow with KeyInfo (KeyName + X509Data/X509SubjectName) + Object + Transforms */
    const char *dec_xml =
        "<Doc><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"sig-dec-1\">"
        "<SignedInfo Id=\"si-dec-1\">"
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>"
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>"
        "<Reference Id=\"r-dec-1\" URI=\"\" Type=\"urn:test\">"
        "<Transforms><Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></Transforms>"
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
        "<DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</DigestValue>"
        "</Reference>"
        "</SignedInfo>"
        "<SignatureValue>BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</SignatureValue>"
        "<KeyInfo Id=\"ki-1\">"
        "<KeyName>test-key-name</KeyName>"
        "<X509Data><X509SubjectName>CN=TestSubject</X509SubjectName></X509Data>"
        "</KeyInfo>"
        "<Object Id=\"obj-dec-1\" MimeType=\"text/xml\" Encoding=\"utf-8\">payload</Object>"
        "</Signature></Doc>";
    CRYPT_XML_BLOB_ dblob = { 1, (ULONG)strlen(dec_xml), (BYTE *)dec_xml };
    HCRYPTXML_ hdoc = NULL;
    hr = fnOpenDec(NULL, 0, NULL, 0, &dblob, &hdoc);
    CHECK(hr == S_OK && hdoc != NULL, "CryptXmlOpenToDecode hr=0x%08lx", (unsigned long)hr);
    if (hdoc) {
        const CRYPT_XML_DOC_CTXT_ *pdoc = NULL;
        hr = fnGetDoc(hdoc, &pdoc);
        CHECK(hr == S_OK && pdoc != NULL, "CryptXmlGetDocContext hr=0x%08lx", (unsigned long)hr);
        if (pdoc) {
            check_guest_ptr(pdoc, "pdoc");
            CHECK(pdoc->cSignature == 1, "pdoc->cSignature=%lu", (unsigned long)pdoc->cSignature);
            check_guest_ptr(pdoc->rgpSignature, "pdoc->rgpSignature");
            if (pdoc->rgpSignature && pdoc->cSignature == 1) {
                const CRYPT_XML_SIGNATURE_ *ds = pdoc->rgpSignature[0];
                check_guest_ptr(ds, "dec sig");
                check_guest_ptr(ds->wszId, "dec sig->wszId");
                check_guest_ptr(ds->SignedInfo.wszId, "dec SignedInfo.wszId");
                check_guest_ptr(ds->SignedInfo.Canonicalization.wszAlgorithm, "dec C14N");
                check_guest_ptr(ds->SignedInfo.SignatureMethod.wszAlgorithm, "dec SigMethod");
                check_guest_ptr(ds->SignedInfo.rgpReference, "dec rgpReference");
                check_guest_ptr(ds->SignatureValue.pbData, "dec SignatureValue.pbData");
                if (ds->SignedInfo.rgpReference && ds->SignedInfo.cReference == 1) {
                    const CRYPT_XML_REFERENCE_ *dr = ds->SignedInfo.rgpReference[0];
                    check_guest_ptr(dr, "dec ref");
                    check_guest_ptr(dr->wszId, "dec ref->wszId");
                    check_guest_ptr(dr->wszUri, "dec ref->wszUri");
                    check_guest_ptr(dr->wszType, "dec ref->wszType");
                    check_guest_ptr(dr->DigestMethod.wszAlgorithm, "dec ref->DigestMethod");
                    check_guest_ptr(dr->DigestValue.pbData, "dec ref->DigestValue.pbData");
                    check_guest_ptr(dr->rgTransform, "dec ref->rgTransform");
                    if (dr->rgTransform && dr->cTransform == 1)
                        check_guest_ptr(dr->rgTransform[0].wszAlgorithm, "dec ref->rgTransform[0]");
                }
                check_guest_ptr(ds->pKeyInfo, "dec pKeyInfo");
                if (ds->pKeyInfo) {
                    check_guest_ptr(ds->pKeyInfo->wszId, "dec pKeyInfo->wszId");
                    check_guest_ptr(ds->pKeyInfo->rgKeyInfo, "dec pKeyInfo->rgKeyInfo");
                    CHECK(ds->pKeyInfo->cKeyInfo == 2, "cKeyInfo=%u", ds->pKeyInfo->cKeyInfo);
                    if (ds->pKeyInfo->rgKeyInfo && ds->pKeyInfo->cKeyInfo == 2) {
                        check_guest_ptr(ds->pKeyInfo->rgKeyInfo[0].wszKeyName, "dec KeyName");
                        check_guest_ptr(ds->pKeyInfo->rgKeyInfo[1].X509Data.rgX509Data, "dec rgX509Data");
                        if (ds->pKeyInfo->rgKeyInfo[1].X509Data.rgX509Data &&
                            ds->pKeyInfo->rgKeyInfo[1].X509Data.cX509Data == 1) {
                            check_guest_ptr(ds->pKeyInfo->rgKeyInfo[1].X509Data.rgX509Data[0].wszSubjectName,
                                            "dec X509SubjectName");
                        }
                    }
                }
                check_guest_ptr(ds->rgpObject, "dec rgpObject");
                if (ds->rgpObject && ds->cObject == 1) {
                    check_guest_ptr(ds->rgpObject[0], "dec rgpObject[0]");
                    check_guest_ptr(ds->rgpObject[0]->wszId, "dec obj->wszId");
                    check_guest_ptr(ds->rgpObject[0]->wszMimeType, "dec obj->wszMimeType");
                    check_guest_ptr(ds->rgpObject[0]->wszEncoding, "dec obj->wszEncoding");
                }
                /* Decoded sig with existing <Object>: CryptXmlAddObject(RO ppObject) rollback must not OOB-erase */
                void *ro2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (ro2) {
                    DWORD oldp2 = 0;
                    VirtualProtect(ro2, 4096, PAGE_READONLY, &oldp2);
                    const char *dec_add_xml = "<Object xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"obj-dec-ro\">x</Object>";
                    CRYPT_XML_BLOB_ dob = { 1, (ULONG)strlen(dec_add_xml), (BYTE *)dec_add_xml };
                    HRESULT hr2 = fnAddObj(ds->hSignature, 0, NULL, 0, &dob, (const CRYPT_XML_OBJECT_ **)ro2);
                    CHECK(FAILED(hr2), "CryptXmlAddObject(decoded, RO ppObject) unexpectedly succeeded");
                    CHECK(ds->cObject == 1, "decoded sig cObject=%lu after RO rollback (want 1)", (unsigned long)ds->cObject);
                    VirtualFree(ro2, 0, MEM_RELEASE);
                }
            }
        }
        CHECK(fnClose(hdoc) == S_OK, "CryptXmlClose(decode) failed");
    }

    FreeLibrary(hmod);
}

static int g_cdf_cb_hits = 0;
static void WINAPI cdf_err_set_errno_cb(DWORD area, DWORD code, WCHAR *line)
{
    (void)area; (void)code; (void)line;
    g_cdf_cb_hits++;
    errno = ENOMSG;
}

static void test_wintrust_cat(void)
{
    HMODULE hmod = LoadLibraryA("wintrust.dll");
    CHECK(hmod != NULL, "LoadLibraryA(wintrust.dll) failed (%lu)", GetLastError());
    if (!hmod) return;

    pCryptCATAdminAcquireContext         fnAcq1       = (pCryptCATAdminAcquireContext)GetProcAddress(hmod, "CryptCATAdminAcquireContext");
    pCryptCATAdminAcquireContext2        fnAcq2       = (pCryptCATAdminAcquireContext2)GetProcAddress(hmod, "CryptCATAdminAcquireContext2");
    pCryptCATAdminReleaseContext         fnRel        = (pCryptCATAdminReleaseContext)GetProcAddress(hmod, "CryptCATAdminReleaseContext");
    pCryptCATAdminCalcHashFromFileHandle fnCalc1      = (pCryptCATAdminCalcHashFromFileHandle)GetProcAddress(hmod, "CryptCATAdminCalcHashFromFileHandle");
    pCryptCATAdminCalcHashFromFileHandle2 fnCalc2     = (pCryptCATAdminCalcHashFromFileHandle2)GetProcAddress(hmod, "CryptCATAdminCalcHashFromFileHandle2");
    pCryptCATAdminEnumCatalogFromHash    fnEnumCat    = (pCryptCATAdminEnumCatalogFromHash)GetProcAddress(hmod, "CryptCATAdminEnumCatalogFromHash");
    pIsCatalogFile                       fnIsCat      = (pIsCatalogFile)GetProcAddress(hmod, "IsCatalogFile");
    pCryptCATOpen                        fnOpen       = (pCryptCATOpen)GetProcAddress(hmod, "CryptCATOpen");
    pCryptCATClose                       fnClose      = (pCryptCATClose)GetProcAddress(hmod, "CryptCATClose");
    pCryptCATPersistStore                fnPersist    = (pCryptCATPersistStore)GetProcAddress(hmod, "CryptCATPersistStore");
    pCryptCATStoreFromHandle             fnStoreFromH = (pCryptCATStoreFromHandle)GetProcAddress(hmod, "CryptCATStoreFromHandle");
    pCryptCATHandleFromStore             fnHFromStore = (pCryptCATHandleFromStore)GetProcAddress(hmod, "CryptCATHandleFromStore");
    pCryptCATPutMemberInfo               fnPutMem     = (pCryptCATPutMemberInfo)GetProcAddress(hmod, "CryptCATPutMemberInfo");
    pCryptCATPutAttrInfo                 fnPutAttr    = (pCryptCATPutAttrInfo)GetProcAddress(hmod, "CryptCATPutAttrInfo");
    pCryptCATPutCatAttrInfo              fnPutCatAttr = (pCryptCATPutCatAttrInfo)GetProcAddress(hmod, "CryptCATPutCatAttrInfo");
    pCryptCATEnumerateMember             fnEnumMem    = (pCryptCATEnumerateMember)GetProcAddress(hmod, "CryptCATEnumerateMember");
    pCryptCATGetMemberInfo               fnGetMem     = (pCryptCATGetMemberInfo)GetProcAddress(hmod, "CryptCATGetMemberInfo");
    pCryptCATEnumerateAttr               fnEnumAttr   = (pCryptCATEnumerateAttr)GetProcAddress(hmod, "CryptCATEnumerateAttr");
    pCryptCATGetAttrInfo                 fnGetAttr    = (pCryptCATGetAttrInfo)GetProcAddress(hmod, "CryptCATGetAttrInfo");
    pCryptCATEnumerateCatAttr            fnEnumCAttr  = (pCryptCATEnumerateCatAttr)GetProcAddress(hmod, "CryptCATEnumerateCatAttr");
    pCryptCATGetCatAttrInfo              fnGetCAttr   = (pCryptCATGetCatAttrInfo)GetProcAddress(hmod, "CryptCATGetCatAttrInfo");
    pCryptCATAllocSortedMemberInfo       fnAllocSort  = (pCryptCATAllocSortedMemberInfo)GetProcAddress(hmod, "CryptCATAllocSortedMemberInfo");
    pCryptCATFreeSortedMemberInfo        fnFreeSort   = (pCryptCATFreeSortedMemberInfo)GetProcAddress(hmod, "CryptCATFreeSortedMemberInfo");
    pCryptCATCDFOpen                     fnCdfOpen    = (pCryptCATCDFOpen)GetProcAddress(hmod, "CryptCATCDFOpen");
    pCryptCATCDFClose                    fnCdfClose   = (pCryptCATCDFClose)GetProcAddress(hmod, "CryptCATCDFClose");
    pCryptCATCDFEnumCatAttributes        fnCdfCatAttr = (pCryptCATCDFEnumCatAttributes)GetProcAddress(hmod, "CryptCATCDFEnumCatAttributes");
    pCryptCATCDFEnumMembersByCDFTag      fnCdfMemTag  = (pCryptCATCDFEnumMembersByCDFTag)GetProcAddress(hmod, "CryptCATCDFEnumMembersByCDFTag");
    pCryptCATCDFEnumAttributes           fnCdfAttr    = (pCryptCATCDFEnumAttributes)GetProcAddress(hmod, "CryptCATCDFEnumAttributes");

    CHECK(fnAcq1 && fnAcq2 && fnRel && fnCalc1 && fnCalc2 && fnEnumCat && fnIsCat &&
          fnOpen && fnClose && fnPersist && fnStoreFromH && fnHFromStore &&
          fnPutMem && fnPutAttr && fnPutCatAttr && fnEnumMem && fnGetMem &&
          fnEnumAttr && fnGetAttr && fnEnumCAttr && fnGetCAttr && fnAllocSort && fnFreeSort &&
          fnCdfOpen && fnCdfClose && fnCdfCatAttr && fnCdfMemTag && fnCdfAttr,
          "wintrust catalog exports missing");
    if (!fnAcq1 || !fnAcq2 || !fnRel || !fnCalc1 || !fnCalc2 || !fnEnumCat || !fnIsCat ||
        !fnOpen || !fnClose || !fnPersist || !fnStoreFromH || !fnHFromStore ||
        !fnPutMem || !fnPutAttr || !fnPutCatAttr || !fnEnumMem || !fnGetMem ||
        !fnEnumAttr || !fnGetAttr || !fnEnumCAttr || !fnGetCAttr || !fnAllocSort || !fnFreeSort ||
        !fnCdfOpen || !fnCdfClose || !fnCdfCatAttr || !fnCdfMemTag || !fnCdfAttr) {
        FreeLibrary(hmod);
        return;
    }

    WCHAR tmp_dir[MAX_PATH] = {0};
    DWORD td_len = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(td_len > 0 && td_len < MAX_PATH - 64, "GetTempPathW failed");

    WCHAR sub_dir[MAX_PATH] = {0};
    wsprintfW(sub_dir, L"%sh44_cxml_cat_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sub_dir, NULL);

    WCHAR sample_path[MAX_PATH] = {0};
    wsprintfW(sample_path, L"%s\\sample.bin", sub_dir);
    HANDLE hw = CreateFileW(sample_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hw != INVALID_HANDLE_VALUE, "CreateFileW(sample.bin) failed (%lu)", GetLastError());
    if (hw != INVALID_HANDLE_VALUE) {
        const char msg[] = "Titania Hunt 44 catalog hash test payload";
        DWORD wr = 0;
        WriteFile(hw, msg, (DWORD)(sizeof(msg) - 1), &wr, NULL);
        CloseHandle(hw);
    }

    /* 2. H44-SCW-03 & H44-SCW-07: CalcHashFromFileHandle{,2} access checks & RO buffers + H44-SCW-08 errno */
    HANDLE hadmin = NULL;
    errno = EXDEV;
    CHECK(fnAcq2(&hadmin, NULL, L"SHA256", NULL, 0) && hadmin != NULL, "AcquireContext2 failed");
    CHECK(errno == EXDEV, "AcquireContext2 clobbered errno=%d", errno);

    HANDLE h_wo = CreateFileW(sample_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h_wo != INVALID_HANDLE_VALUE, "open write-only failed (%lu)", GetLastError());
    if (h_wo != INVALID_HANDLE_VALUE) {
        DWORD hlen = 0;
        errno = EXDEV;
        SetLastError(0);
        BOOL ok = fnCalc1(h_wo, &hlen, NULL, 0);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "CalcHash1(write-only, size-query) ok=%d err=%lu (want ERROR_ACCESS_DENIED)",
              ok, GetLastError());
        CHECK(errno == EXDEV, "CalcHash1(write-only) clobbered errno=%d", errno);

        BYTE hbuf[64];
        hlen = sizeof(hbuf);
        SetLastError(0);
        ok = fnCalc1(h_wo, &hlen, hbuf, 0);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "CalcHash1(write-only, buf) ok=%d err=%lu", ok, GetLastError());

        hlen = 0;
        SetLastError(0);
        ok = fnCalc2(hadmin, h_wo, &hlen, NULL, 0);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "CalcHash2(write-only, size-query) ok=%d err=%lu", ok, GetLastError());
        CloseHandle(h_wo);
    }

    HANDLE h_meta = CreateFileW(sample_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h_meta != INVALID_HANDLE_VALUE, "open metadata-only failed (%lu)", GetLastError());
    if (h_meta != INVALID_HANDLE_VALUE) {
        DWORD hlen = 0;
        SetLastError(0);
        BOOL ok = fnCalc1(h_meta, &hlen, NULL, 0);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "CalcHash1(meta-only, size-query) ok=%d err=%lu", ok, GetLastError());
        CloseHandle(h_meta);
    }

    HANDLE h_ro = CreateFileW(sample_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h_ro != INVALID_HANDLE_VALUE, "open read-only failed (%lu)", GetLastError());
    if (h_ro != INVALID_HANDLE_VALUE) {
        DWORD hlen = 0;
        errno = EXDEV;
        CHECK(fnCalc1(h_ro, &hlen, NULL, 0) && hlen == 20 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "CalcHash1(size-query) failed len=%lu err=%lu", (unsigned long)hlen, GetLastError());
        CHECK(errno == EXDEV, "CalcHash1(size-query) clobbered errno=%d", errno);

        void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_page != NULL, "VirtualAlloc ro_page failed");
        if (ro_page) {
            *(DWORD *)ro_page = 64;
            DWORD oldp = 0;
            VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

            /* RO len pointer */
            SetLastError(0);
            BOOL ok = fnCalc1(h_ro, (DWORD *)ro_page, NULL, 0);
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CalcHash1(RO len) ok=%d err=%lu", ok, GetLastError());

            /* RO out buffer */
            hlen = 64;
            SetLastError(0);
            ok = fnCalc1(h_ro, &hlen, (BYTE *)ro_page, 0);
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CalcHash1(RO out) ok=%d err=%lu", ok, GetLastError());

            VirtualFree(ro_page, 0, MEM_RELEASE);
        }

        BYTE sha1_out[32] = {0}, sha256_out[32] = {0};
        hlen = sizeof(sha1_out);
        errno = EXDEV;
        CHECK(fnCalc1(h_ro, &hlen, sha1_out, 0) && hlen == 20 && GetLastError() == 0,
              "CalcHash1(valid) failed len=%lu err=%lu", (unsigned long)hlen, GetLastError());
        CHECK(errno == EXDEV, "CalcHash1(valid) clobbered errno=%d", errno);

        hlen = sizeof(sha256_out);
        errno = EXDEV;
        CHECK(fnCalc2(hadmin, h_ro, &hlen, sha256_out, 0) && hlen == 32 && GetLastError() == 0,
              "CalcHash2(valid) failed len=%lu err=%lu", (unsigned long)hlen, GetLastError());
        CHECK(errno == EXDEV, "CalcHash2(valid) clobbered errno=%d", errno);

        /* EnumCatalogFromHash errno preservation */
        errno = EXDEV;
        HANDLE hci = fnEnumCat(hadmin, sha256_out, 32, 0, NULL);
        (void)hci;
        CHECK(errno == EXDEV, "EnumCatalogFromHash clobbered errno=%d", errno);

        CloseHandle(h_ro);
    }

    fnRel(hadmin, 0);

    /* 3. H44-SCW-02: CryptCAT* live object graph < 2 GiB on i386 + H44-SCW-08 errno preservation */
    WCHAR missing_cat[MAX_PATH] = {0};
    wsprintfW(missing_cat, L"%s\\does_not_exist_1440.cat", sub_dir);
    errno = EXDEV;
    HANDLE hmiss = fnOpen(missing_cat, 4 /* CRYPTCAT_OPEN_EXISTING */, 0, 0x100, 0x10001);
    CHECK(hmiss == INVALID_HANDLE_VALUE, "CryptCATOpen(missing) unexpectedly succeeded");
    CHECK(errno == EXDEV, "CryptCATOpen(missing) clobbered errno=%d", errno);

    errno = EXDEV;
    CHECK(!fnIsCat(NULL, missing_cat), "IsCatalogFile(missing) returned TRUE");
    CHECK(errno == EXDEV, "IsCatalogFile(missing) clobbered errno=%d", errno);

    WCHAR cat_path[MAX_PATH] = {0};
    wsprintfW(cat_path, L"%s\\test_1440.cat", sub_dir);
    errno = EXDEV;
    HANDLE hcat = fnOpen(cat_path, 1 /* CRYPTCAT_OPEN_CREATENEW */, 0, 0x100, 0x10001);
    CHECK(hcat != INVALID_HANDLE_VALUE && hcat != NULL, "CryptCATOpen(CREATENEW) failed (%lu)", GetLastError());
    CHECK(errno == EXDEV, "CryptCATOpen(CREATENEW) clobbered errno=%d", errno);

    if (hcat && hcat != INVALID_HANDLE_VALUE) {
        CRYPTCATSTORE_ *pstore = fnStoreFromH(hcat);
        check_guest_ptr(pstore, "pstore");
        if (pstore) {
            check_guest_ptr(pstore->pwszP7File, "pstore->pwszP7File");
            CHECK(fnHFromStore(pstore) == hcat, "CryptCATHandleFromStore mismatch");
        }

        BYTE fake_digest[20] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20 };
        SIP_INDIRECT_DATA_ ind;
        memset(&ind, 0, sizeof(ind));
        ind.Data.pszObjId = (char *)"1.3.6.1.4.1.311.2.1.18";
        ind.DigestAlgorithm.pszObjId = (char *)"1.3.14.3.2.26";
        ind.Digest.cbData = sizeof(fake_digest);
        ind.Digest.pbData = fake_digest;
        GUID g_flat = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C,0x47,0x00,0xC0,0x4F,0xC2,0x95,0xEE } };

        CRYPTCATMEMBER_ *pmem = fnPutMem(hcat, sample_path, (WCHAR *)L"MEMTAG1", &g_flat, 0x200,
                                         sizeof(ind), (BYTE *)&ind);
        check_guest_ptr(pmem, "PutMemberInfo pmem");
        if (pmem) {
            check_guest_ptr(pmem->pwszReferenceTag, "pmem->pwszReferenceTag");
            check_guest_ptr(pmem->pwszFileName, "pmem->pwszFileName");
            check_guest_ptr(pmem->pIndirectData, "pmem->pIndirectData");
            if (pmem->pIndirectData) {
                check_guest_ptr(pmem->pIndirectData->Data.pszObjId, "pIndirectData->Data.pszObjId");
                check_guest_ptr(pmem->pIndirectData->DigestAlgorithm.pszObjId, "pIndirectData->DigestAlgorithm.pszObjId");
                check_guest_ptr(pmem->pIndirectData->Digest.pbData, "pIndirectData->Digest.pbData");
            }
            check_guest_ptr(pmem->sEncodedIndirectData.pbData, "pmem->sEncodedIndirectData.pbData");
            check_guest_ptr(pmem->sEncodedMemberInfo.pbData, "pmem->sEncodedMemberInfo.pbData");

            const WCHAR aval[] = L"MemberAttrVal";
            CRYPTCATATTRIBUTE_ *pa = fnPutAttr(hcat, pmem, (WCHAR *)L"MATTR1", 0x10010001u,
                                               sizeof(aval), (BYTE *)aval);
            check_guest_ptr(pa, "PutAttrInfo pa");
            if (pa) {
                check_guest_ptr(pa->pwszReferenceTag, "pa->pwszReferenceTag");
                check_guest_ptr(pa->pbValue, "pa->pbValue");
            }

            CRYPTCATATTRIBUTE_ *pa_e = fnEnumAttr(hcat, pmem, NULL);
            CHECK(pa_e == pa, "EnumerateAttr mismatch");
            check_guest_ptr(fnGetAttr(hcat, pmem, (WCHAR *)L"MATTR1"), "GetAttrInfo");
        }

        const WCHAR cval[] = L"CatAttrVal";
        CRYPTCATATTRIBUTE_ *pca = fnPutCatAttr(hcat, (WCHAR *)L"CATATTR1", 0x10010001u,
                                               sizeof(cval), (BYTE *)cval);
        check_guest_ptr(pca, "PutCatAttrInfo pca");
        if (pca) {
            check_guest_ptr(pca->pwszReferenceTag, "pca->pwszReferenceTag");
            check_guest_ptr(pca->pbValue, "pca->pbValue");
        }

        CHECK(fnEnumMem(hcat, NULL) == pmem, "EnumerateMember mismatch");
        CHECK(fnGetMem(hcat, (WCHAR *)L"MEMTAG1") == pmem, "GetMemberInfo mismatch");
        CHECK(fnEnumCAttr(hcat, NULL) == pca, "EnumerateCatAttr mismatch");
        CHECK(fnGetCAttr(hcat, (WCHAR *)L"CATATTR1") == pca, "GetCatAttrInfo mismatch");

        CRYPTCATMEMBER_ *psort = fnAllocSort(hcat, (WCHAR *)L"MEMTAG1");
        check_guest_ptr(psort, "AllocSortedMemberInfo psort");
        if (psort) {
            check_guest_ptr(psort->pwszReferenceTag, "psort->pwszReferenceTag");
            check_guest_ptr(psort->pwszFileName, "psort->pwszFileName");
            check_guest_ptr(psort->pIndirectData, "psort->pIndirectData");
            if (psort->pIndirectData)
                check_guest_ptr(psort->pIndirectData->Digest.pbData, "psort->pIndirectData->Digest.pbData");
            check_guest_ptr(psort->sEncodedIndirectData.pbData, "psort->sEncodedIndirectData.pbData");
            check_guest_ptr(psort->sEncodedMemberInfo.pbData, "psort->sEncodedMemberInfo.pbData");
            fnFreeSort(hcat, psort);
        }

        errno = EXDEV;
        CHECK(fnPersist(hcat), "CryptCATPersistStore failed (%lu)", GetLastError());
        CHECK(errno == EXDEV, "CryptCATPersistStore clobbered errno=%d", errno);
        CHECK(fnClose(hcat), "CryptCATClose failed");
    }

    /* Re-open persisted catalog and verify decoded guest pointers & IsCatalogFile */
    errno = EXDEV;
    CHECK(fnIsCat(NULL, cat_path), "IsCatalogFile(persisted) returned FALSE");
    CHECK(errno == EXDEV, "IsCatalogFile(persisted) clobbered errno=%d", errno);

    HANDLE hcat2 = fnOpen(cat_path, 4 /* CRYPTCAT_OPEN_EXISTING */, 0, 0, 0);
    CHECK(hcat2 != INVALID_HANDLE_VALUE && hcat2 != NULL, "CryptCATOpen(EXISTING) failed (%lu)", GetLastError());
    if (hcat2 && hcat2 != INVALID_HANDLE_VALUE) {
        CRYPTCATMEMBER_ *rm = fnEnumMem(hcat2, NULL);
        check_guest_ptr(rm, "reloaded member");
        if (rm) {
            check_guest_ptr(rm->pwszReferenceTag, "reloaded rm->pwszReferenceTag");
            check_guest_ptr(rm->pIndirectData, "reloaded rm->pIndirectData");
            if (rm->pIndirectData)
                check_guest_ptr(rm->pIndirectData->Digest.pbData, "reloaded rm->pIndirectData->Digest.pbData");
            CRYPTCATATTRIBUTE_ *ra = fnEnumAttr(hcat2, rm, NULL);
            check_guest_ptr(ra, "reloaded member attr");
            if (ra) {
                check_guest_ptr(ra->pwszReferenceTag, "reloaded ra->pwszReferenceTag");
                check_guest_ptr(ra->pbValue, "reloaded ra->pbValue");
            }
        }
        CRYPTCATATTRIBUTE_ *rca = fnEnumCAttr(hcat2, NULL);
        check_guest_ptr(rca, "reloaded cat attr");
        if (rca) {
            check_guest_ptr(rca->pwszReferenceTag, "reloaded rca->pwszReferenceTag");
            check_guest_ptr(rca->pbValue, "reloaded rca->pbValue");
        }
        fnClose(hcat2);
    }

    /* 4. CryptCATCDF* guest pointers (< 2 GiB on i386) + KeepErrno off callbacks */
    WCHAR missing_cdf[MAX_PATH] = {0};
    wsprintfW(missing_cdf, L"%s\\missing_1440.cdf", sub_dir);
    errno = EXDEV;
    CHECK(fnCdfOpen(missing_cdf, NULL) == NULL, "CryptCATCDFOpen(missing) unexpectedly succeeded");
    CHECK(errno == EXDEV, "CryptCATCDFOpen(missing) clobbered errno=%d", errno);

    WCHAR cdf_path[MAX_PATH] = {0};
    wsprintfW(cdf_path, L"%s\\test_1440.cdf", sub_dir);
    HANDLE hcdf_f = CreateFileW(cdf_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hcdf_f != INVALID_HANDLE_VALUE, "CreateFileW(test_1440.cdf) failed");
    if (hcdf_f != INVALID_HANDLE_VALUE) {
        char sub_dir_a[MAX_PATH] = {0};
        WideCharToMultiByte(CP_UTF8, 0, sub_dir, -1, sub_dir_a, sizeof(sub_dir_a), NULL, NULL);
        char cdf_body[1024];
        snprintf(cdf_body, sizeof(cdf_body),
                 "[CatalogHeader]\r\n"
                 "Name=cdf_out_1440.cat\r\n"
                 "ResultDir=%s\r\n"
                 "PublicVersion=1\r\n"
                 "BadHeaderLineNoEquals\r\n"
                 "CATATTR1=0x10010001:CdfCatTag:CdfCatVal\r\n"
                 "[CatalogFiles]\r\n"
                 "tag1=sample.bin\r\n"
                 "tag1ATTR1=0x10010001:CdfMemTag:CdfMemVal\r\n",
                 sub_dir_a);
        DWORD wr = 0;
        WriteFile(hcdf_f, cdf_body, (DWORD)strlen(cdf_body), &wr, NULL);
        CloseHandle(hcdf_f);
    }

    g_cdf_cb_hits = 0;
    errno = EXDEV;
    CRYPTCATCDF_ *pcdf = fnCdfOpen(cdf_path, cdf_err_set_errno_cb);
    check_guest_ptr(pcdf, "CryptCATCDFOpen pcdf");
    CHECK(g_cdf_cb_hits >= 1, "CDF parse error callback was not invoked");
    /* KeepErrno must NOT wrap the guest callback: callback set errno=ENOMSG */
    CHECK(errno == ENOMSG, "KeepErrno clobbered guest callback errno (got %d, want ENOMSG=%d)", errno, ENOMSG);
    if (pcdf) {
        check_guest_ptr(pcdf->pwszResultDir, "pcdf->pwszResultDir");
        CRYPTCATATTRIBUTE_ *cattr = fnCdfCatAttr(pcdf, NULL, NULL);
        check_guest_ptr(cattr, "CDF cat attr");
        if (cattr) {
            check_guest_ptr(cattr->pwszReferenceTag, "CDF cattr->pwszReferenceTag");
            check_guest_ptr(cattr->pbValue, "CDF cattr->pbValue");
        }
        CRYPTCATMEMBER_ *cmem = NULL;
        errno = EXDEV;
        WCHAR *mtag = fnCdfMemTag(pcdf, NULL, NULL, &cmem);
        CHECK(errno == EXDEV, "CDFEnumMembersByCDFTag clobbered errno=%d", errno);
        check_guest_ptr(mtag, "CDF member tag");
        check_guest_ptr(cmem, "CDF member");
        if (cmem) {
            check_guest_ptr(cmem->pwszReferenceTag, "CDF cmem->pwszReferenceTag");
            check_guest_ptr(cmem->pwszFileName, "CDF cmem->pwszFileName");
            check_guest_ptr(cmem->pIndirectData, "CDF cmem->pIndirectData");
            CRYPTCATATTRIBUTE_ *mattr = fnCdfAttr(pcdf, cmem, NULL, NULL);
            check_guest_ptr(mattr, "CDF member attr");
            if (mattr) {
                check_guest_ptr(mattr->pwszReferenceTag, "CDF mattr->pwszReferenceTag");
                check_guest_ptr(mattr->pbValue, "CDF mattr->pbValue");
            }
        }
        errno = EXDEV;
        CHECK(fnCdfClose(pcdf), "CryptCATCDFClose failed");
        CHECK(errno == EXDEV, "CryptCATCDFClose clobbered errno=%d", errno);
    }

    /* Cleanup temp files */
    WCHAR cdf_out_cat[MAX_PATH] = {0};
    wsprintfW(cdf_out_cat, L"%s\\cdf_out_1440.cat", sub_dir);
    DeleteFileW(cdf_out_cat);
    DeleteFileW(cdf_path);
    DeleteFileW(cat_path);
    DeleteFileW(sample_path);
    RemoveDirectoryW(sub_dir);

    FreeLibrary(hmod);
}

int main(void)
{
    test_cryptxml();
    test_wintrust_cat();
    if (g_fails) {
        printf("TEST_H44_P1_SCW_CXML_CAT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H44_P1_SCW_CXML_CAT_1440 OK\n");
    return 0;
}
