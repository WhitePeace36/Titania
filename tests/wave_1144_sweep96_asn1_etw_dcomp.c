/*
 * wave_1144_sweep96_asn1_etw_dcomp.c — Wave #18 sweep96 Win11 26100 parity regression test:
 *   1. msasn1.dll:   ASN1BEREncExplicitTag emits definite length even under CER (0x200).
 *   2. cryptxml.dll: CryptXmlFindAlgorithmInfo wszCNGAlgid/wszCNGExtraAlgid ordering for
 *                    asymmetric signature algorithms; CryptXmlEncode omits redundant
 *                    xmlns="http://www.w3.org/2000/09/xmldsig#" on <Object> children (563 B).
 *   3. wintrust.dll: CryptCATOpen(CRYPTCAT_OPEN_EXISTING) rejects non-catalog files with
 *                    ERROR_INVALID_DATA (13); WinVerifyTrust(NULL pWVTData) raises 0xC0000005.
 *   4. wevtapi.dll:  EvtCreateBookmark / EvtRender canonical XML formatting (CRLF, 2-space
 *                    indent, IsCurrent='false' omitted), malformed XML -> ERROR_INVALID_PARAMETER (87);
 *                    EvtOpenPublisherMetadata unknown -> ERROR_FILE_NOT_FOUND (2), empty L"" -> OK.
 *   5. tdh.dll:      TdhFormatProperty HEXINT* uppercase hex ("0xAB25"); UNICODESTRING non-zero
 *                    PropertyLength in WCHARs exceeding UserDataLength -> ERROR_BUFFER_OVERFLOW (111).
 *   6. dcomp.dll:    DCompositionCreateDevice3(NULL, IID_IDCompositionDevice3) -> E_NOINTERFACE;
 *                    DCompositionCreateSurfaceHandle with ACCESS_SYSTEM_SECURITY -> 0xD0000061.
 *   7. d3d10.dll:    D3D10CreateDevice(D3D10_DRIVER_TYPE_NULL) accepted (including high-word flags).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

static uint32_t fnv1a(const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

/* ---- 1. msasn1.dll ---- */
#pragma pack(push, 8)
typedef struct T_ASN1enc_s *T_ASN1enc;
typedef struct T_ASN1dec_s *T_ASN1dec;
typedef struct T_ASN1mod_s *T_ASN1mod;
typedef int32_t (WINAPI *T_ASN1BerEncFn)(T_ASN1enc, uint32_t, void *);
typedef int32_t (WINAPI *T_ASN1BerDecFn)(T_ASN1dec, uint32_t, void *);
typedef void (WINAPI *T_ASN1FreeFn)(void *);
typedef void (WINAPI *T_ASN1GenFn)(void);
typedef struct { uint32_t length; uint8_t *value; } T_ASN1oct;
typedef struct { uint16_t count; uint32_t value[16]; } T_ASN1oid2;
struct T_ASN1enc_s {
    uint32_t magic, version;
    T_ASN1mod module;
    uint8_t *buf;
    uint32_t size, len;
    int32_t err;
    uint32_t bit;
    uint8_t *pos;
    uint32_t cbExtraHeader, eRule, dwFlags;
};
typedef struct {
    uint32_t eOption;
    union {
        uint32_t eRule;
        uint32_t cbRequiredDecodedBufSize;
        struct { uint8_t *pbBuf; uint32_t cbBufSize; } Buffer;
    } u;
} T_ASN1opt;
#pragma pack(pop)

typedef struct { uint8_t b; int32_t s; uint32_t u; T_ASN1oct oct; T_ASN1oid2 oid; } T_PDU;

static int (WINAPI *p_ASN1BEREncExplicitTag)(T_ASN1enc, uint32_t, uint32_t *);
static int (WINAPI *p_ASN1BEREncEndOfContents)(T_ASN1enc, uint32_t);
static int (WINAPI *p_ASN1BEREncBool)(T_ASN1enc, uint32_t, uint8_t);
static int (WINAPI *p_ASN1BEREncS32)(T_ASN1enc, uint32_t, int32_t);
static int (WINAPI *p_ASN1BEREncU32)(T_ASN1enc, uint32_t, uint32_t);
static int (WINAPI *p_ASN1BEREncOctetString)(T_ASN1enc, uint32_t, uint32_t, uint8_t *);
static int (WINAPI *p_ASN1BEREncObjectIdentifier2)(T_ASN1enc, uint32_t, T_ASN1oid2 *);
static int (WINAPI *p_ASN1BERDecExplicitTag)(T_ASN1dec, uint32_t, T_ASN1dec *, uint8_t **);
static int (WINAPI *p_ASN1BERDecEndOfContents)(T_ASN1dec, T_ASN1dec, uint8_t *);
static int (WINAPI *p_ASN1BERDecBool)(T_ASN1dec, uint32_t, uint8_t *);
static int (WINAPI *p_ASN1BERDecS32Val)(T_ASN1dec, uint32_t, int32_t *);
static int (WINAPI *p_ASN1BERDecU32Val)(T_ASN1dec, uint32_t, uint32_t *);
static int (WINAPI *p_ASN1BERDecOctetString)(T_ASN1dec, uint32_t, T_ASN1oct *);
static int (WINAPI *p_ASN1BERDecObjectIdentifier2)(T_ASN1dec, uint32_t, T_ASN1oid2 *);

static int32_t WINAPI enc_pdu(T_ASN1enc enc, uint32_t tag, void *data)
{
    T_PDU *p = (T_PDU *)data;
    uint32_t lo = 0;
    if (!p_ASN1BEREncExplicitTag(enc, tag ? tag : 0x10u, &lo)) return 0;
    if (!p_ASN1BEREncBool(enc, 0x01u, p->b)) return 0;
    if (!p_ASN1BEREncS32(enc, 0x02u, p->s)) return 0;
    if (!p_ASN1BEREncU32(enc, 0x02u, p->u)) return 0;
    if (!p_ASN1BEREncOctetString(enc, 0x04u, p->oct.length, p->oct.value)) return 0;
    if (!p_ASN1BEREncObjectIdentifier2(enc, 0x06u, &p->oid)) return 0;
    return p_ASN1BEREncEndOfContents(enc, lo);
}

static int32_t WINAPI dec_pdu(T_ASN1dec dec, uint32_t tag, void *data)
{
    T_PDU *p = (T_PDU *)data;
    T_ASN1dec sub = NULL;
    uint8_t *end = NULL;
    if (!p_ASN1BERDecExplicitTag(dec, tag ? tag : 0x10u, &sub, &end)) return 0;
    if (!p_ASN1BERDecBool(sub, 0x01u, &p->b)) return 0;
    if (!p_ASN1BERDecS32Val(sub, 0x02u, &p->s)) return 0;
    if (!p_ASN1BERDecU32Val(sub, 0x02u, &p->u)) return 0;
    if (!p_ASN1BERDecOctetString(sub, 0x04u, &p->oct)) return 0;
    if (!p_ASN1BERDecObjectIdentifier2(sub, 0x06u, &p->oid)) return 0;
    return p_ASN1BERDecEndOfContents(dec, sub, end);
}

static void WINAPI free_pdu(void *data) { (void)data; }

static void test_msasn1(void)
{
    HMODULE m = LoadLibraryA("msasn1.dll");
    CHECK(m != NULL, "LoadLibrary(msasn1.dll)");
    if (!m) return;

    T_ASN1mod (WINAPI *p_ASN1_CreateModule)(uint32_t, uint32_t, uint32_t, uint32_t, const T_ASN1GenFn *, const T_ASN1GenFn *, const T_ASN1FreeFn *, const uint32_t *, uint32_t) = NULL;
    void (WINAPI *p_ASN1_CloseModule)(T_ASN1mod) = NULL;
    int32_t (WINAPI *p_ASN1_CreateEncoder)(T_ASN1mod, T_ASN1enc *, uint8_t *, uint32_t, T_ASN1enc) = NULL;
    void (WINAPI *p_ASN1_CloseEncoder)(T_ASN1enc) = NULL;
    void (WINAPI *p_ASN1_FreeEncoded)(T_ASN1enc, void *) = NULL;
    int32_t (WINAPI *p_ASN1_Encode)(T_ASN1enc, void *, uint32_t, uint32_t, uint8_t *, uint32_t) = NULL;
    int32_t (WINAPI *p_ASN1_CreateDecoder)(T_ASN1mod, T_ASN1dec *, uint8_t *, uint32_t, T_ASN1dec) = NULL;
    void (WINAPI *p_ASN1_CloseDecoder)(T_ASN1dec) = NULL;
    void (WINAPI *p_ASN1_FreeDecoded)(T_ASN1dec, void *, uint32_t) = NULL;
    int32_t (WINAPI *p_ASN1_Decode)(T_ASN1dec, void **, uint32_t, uint32_t, uint8_t *, uint32_t) = NULL;
    int32_t (WINAPI *p_ASN1_SetEncoderOption)(T_ASN1enc, T_ASN1opt *) = NULL;

    LOAD(m, ASN1_CreateModule); LOAD(m, ASN1_CloseModule);
    LOAD(m, ASN1_CreateEncoder); LOAD(m, ASN1_CloseEncoder); LOAD(m, ASN1_FreeEncoded); LOAD(m, ASN1_Encode);
    LOAD(m, ASN1_CreateDecoder); LOAD(m, ASN1_CloseDecoder); LOAD(m, ASN1_FreeDecoded); LOAD(m, ASN1_Decode);
    LOAD(m, ASN1_SetEncoderOption);
    LOAD(m, ASN1BEREncExplicitTag); LOAD(m, ASN1BEREncEndOfContents); LOAD(m, ASN1BEREncBool);
    LOAD(m, ASN1BEREncS32); LOAD(m, ASN1BEREncU32); LOAD(m, ASN1BEREncOctetString); LOAD(m, ASN1BEREncObjectIdentifier2);
    LOAD(m, ASN1BERDecExplicitTag); LOAD(m, ASN1BERDecEndOfContents); LOAD(m, ASN1BERDecBool);
    LOAD(m, ASN1BERDecS32Val); LOAD(m, ASN1BERDecU32Val); LOAD(m, ASN1BERDecOctetString); LOAD(m, ASN1BERDecObjectIdentifier2);
    CHECK(p_ASN1_CreateModule && p_ASN1_Encode && p_ASN1_Decode && p_ASN1_SetEncoderOption, "msasn1 exports");
    if (!p_ASN1_CreateModule || !p_ASN1_Encode || !p_ASN1_Decode || !p_ASN1_SetEncoderOption) return;

    static const T_ASN1FreeFn frees[1] = { free_pdu };
    static const uint32_t sizes[1] = { (uint32_t)sizeof(T_PDU) };
    T_ASN1GenFn encs[1], decs[1];
    T_ASN1BerEncFn ef = enc_pdu;
    T_ASN1BerDecFn df = dec_pdu;
    memcpy(&encs[0], &ef, sizeof(ef));
    memcpy(&decs[0], &df, sizeof(df));

    T_ASN1mod mod = p_ASN1_CreateModule(0x36395753u, 0x0400u, 0, 1, encs, decs, frees, sizes, 0);
    T_ASN1enc enc = NULL;
    T_ASN1dec dec = NULL;
    CHECK(mod != NULL && p_ASN1_CreateEncoder(mod, &enc, NULL, 0, NULL) == 0 &&
          p_ASN1_CreateDecoder(mod, &dec, NULL, 0, NULL) == 0, "msasn1 init");
    if (!mod || !enc || !dec) return;

    BYTE oct[4] = { 0x11, 0x22, 0x33, 0x44 };
    T_PDU in_p = { 1, -1234, 0x123456u, { 4, oct }, { 4, { 1, 2, 840, 321 } } };

    /* Encode under DER, then switch to CER (0x200) and BER (0x100): must be identical definite length! */
    BYTE der_copy[128];
    uint32_t der_len = 0;
    CHECK(p_ASN1_Encode(enc, &in_p, 0, 0x10u, NULL, 0) == 0 && enc->buf && enc->len < sizeof(der_copy), "DER encode");
    der_len = enc->len;
    memcpy(der_copy, enc->buf, der_len);
    CHECK(der_copy[0] == 0x30u && der_copy[1] != 0x80u, "DER definite tag/len");
    p_ASN1_FreeEncoded(enc, enc->buf);

    static const uint32_t rules[2] = { 0x0200u /* CER */, 0x0100u /* BER */ };
    for (int i = 0; i < 2; i++) {
        T_ASN1opt opt;
        memset(&opt, 0, sizeof(opt));
        opt.eOption = 0x101u;
        opt.u.eRule = rules[i];
        CHECK(p_ASN1_SetEncoderOption(enc, &opt) == 0, "SetEncoderOption 0x%x", rules[i]);
        CHECK(p_ASN1_Encode(enc, &in_p, 0, 0x10u, NULL, 0) == 0 && enc->buf, "encode rule 0x%x", rules[i]);
        CHECK(enc->len == der_len && memcmp(enc->buf, der_copy, der_len) == 0,
              "rule 0x%x definite length match: got len=%u want %u (b[1]=0x%02x)",
              rules[i], enc->len, der_len, enc->buf ? enc->buf[1] : 0u);
        void *out_p = NULL;
        CHECK(p_ASN1_Decode(dec, &out_p, 0, 0x08u, enc->buf, enc->len) == 0 && out_p, "decode rule 0x%x", rules[i]);
        if (out_p) {
            T_PDU *q = (T_PDU *)out_p;
            CHECK(q->b == in_p.b && q->s == in_p.s && q->u == in_p.u &&
                  q->oct.length == 4 && memcmp(q->oct.value, oct, 4) == 0 &&
                  q->oid.count == 4 && q->oid.value[3] == 321, "decoded PDU fields match");
            p_ASN1_FreeDecoded(dec, out_p, 0);
        }
        p_ASN1_FreeEncoded(enc, enc->buf);
    }

    p_ASN1_CloseDecoder(dec);
    p_ASN1_CloseEncoder(enc);
    p_ASN1_CloseModule(mod);
}

/* ---- 2. cryptxml.dll ---- */
typedef void *T_HCRYPTXML;
typedef struct { DWORD dwCharset; ULONG cbData; BYTE *pbData; } T_CXML_BLOB;
typedef struct { ULONG cbSize; const WCHAR *wszAlgorithm; T_CXML_BLOB Encoded; } T_CXML_ALG;
typedef struct { ULONG cbSize; DWORD dwErrorStatus; DWORD dwInfoStatus; } T_CXML_STATUS;
typedef struct {
    DWORD cbSize;
    const WCHAR *wszAlgorithmURI;
    const WCHAR *wszName;
    DWORD dwGroupId;
    const WCHAR *wszCNGAlgid;
    const WCHAR *wszCNGExtraAlgid;
    DWORD dwSignFlags;
    DWORD dwVerifyFlags;
    void *pvPaddingInfo;
    void *pvExtraInfo;
} T_CXML_ALG_INFO;
typedef HRESULT (WINAPI *T_CXML_WRITE_CB)(void *, const BYTE *, ULONG);
typedef struct { BYTE buf[2048]; ULONG len; } T_XBUF;

static HRESULT WINAPI xbuf_write(void *st, const BYTE *pb, ULONG cb)
{
    T_XBUF *xb = (T_XBUF *)st;
    if (xb->len + cb >= sizeof(xb->buf)) return E_OUTOFMEMORY;
    memcpy(xb->buf + xb->len, pb, cb);
    xb->len += cb;
    xb->buf[xb->len] = 0;
    return S_OK;
}

static void test_cryptxml(void)
{
    HMODULE m = LoadLibraryA("cryptxml.dll");
    CHECK(m != NULL, "LoadLibrary(cryptxml.dll)");
    if (!m) return;

    const T_CXML_ALG_INFO *(WINAPI *p_CryptXmlFindAlgorithmInfo)(DWORD, const void *, DWORD, DWORD) = NULL;
    HRESULT (WINAPI *p_CryptXmlOpenToEncode)(const void *, DWORD, const WCHAR *, const void *, ULONG, const void *, T_HCRYPTXML *) = NULL;
    HRESULT (WINAPI *p_CryptXmlOpenToDecode)(const void *, DWORD, const void *, ULONG, const T_CXML_BLOB *, T_HCRYPTXML *) = NULL;
    HRESULT (WINAPI *p_CryptXmlAddObject)(T_HCRYPTXML, DWORD, const void *, ULONG, const T_CXML_BLOB *, const void **) = NULL;
    HRESULT (WINAPI *p_CryptXmlCreateReference)(T_HCRYPTXML, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const T_CXML_ALG *, ULONG, const T_CXML_ALG *, T_HCRYPTXML *) = NULL;
    HRESULT (WINAPI *p_CryptXmlSetHMACSecret)(T_HCRYPTXML, const BYTE *, ULONG) = NULL;
    HRESULT (WINAPI *p_CryptXmlSign)(T_HCRYPTXML, ULONG_PTR, DWORD, DWORD, DWORD, const void *, const T_CXML_ALG *, const T_CXML_ALG *) = NULL;
    HRESULT (WINAPI *p_CryptXmlEncode)(T_HCRYPTXML, DWORD, const void *, ULONG, void *, T_CXML_WRITE_CB) = NULL;
    HRESULT (WINAPI *p_CryptXmlGetStatus)(T_HCRYPTXML, T_CXML_STATUS *) = NULL;
    HRESULT (WINAPI *p_CryptXmlClose)(T_HCRYPTXML) = NULL;

    LOAD(m, CryptXmlFindAlgorithmInfo); LOAD(m, CryptXmlOpenToEncode); LOAD(m, CryptXmlOpenToDecode);
    LOAD(m, CryptXmlAddObject); LOAD(m, CryptXmlCreateReference); LOAD(m, CryptXmlSetHMACSecret);
    LOAD(m, CryptXmlSign); LOAD(m, CryptXmlEncode); LOAD(m, CryptXmlGetStatus); LOAD(m, CryptXmlClose);
    CHECK(p_CryptXmlFindAlgorithmInfo && p_CryptXmlEncode, "cryptxml exports");
    if (!p_CryptXmlFindAlgorithmInfo || !p_CryptXmlEncode) return;

    /* Verify wszCNGAlgid (hash) & wszCNGExtraAlgid (key) on asymmetric signature algorithms */
    static const struct { const WCHAR *uri; const WCHAR *name; const WCHAR *cng; const WCHAR *extra; } cases[] = {
        { L"http://www.w3.org/2000/09/xmldsig#rsa-sha1",       L"RSA-SHA1",     L"SHA1",   L"RSA" },
        { L"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",L"RSA-SHA256",   L"SHA256", L"RSA" },
        { L"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",L"RSA-SHA384",   L"SHA384", L"RSA" },
        { L"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",L"RSA-SHA512",   L"SHA512", L"RSA" },
        { L"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",L"ECDSA-SHA256",L"SHA256",L"ECDSA_P256" },
        { L"http://www.w3.org/2000/09/xmldsig#dsa-sha1",       L"DSA-SHA1",     L"SHA1",   L"DSA" },
        { L"http://www.w3.org/2009/xmldsig11#dsa-sha256",      L"DSA-SHA256",   L"SHA256", L"DSA" },
        { L"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",L"HMAC-SHA256", L"SHA256", NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const T_CXML_ALG_INFO *ai = p_CryptXmlFindAlgorithmInfo(1, cases[i].uri, 0, 0);
        CHECK(ai != NULL && ai->dwGroupId == 2 &&
              wcscmp(ai->wszName, cases[i].name) == 0 &&
              wcscmp(ai->wszCNGAlgid, cases[i].cng) == 0 &&
              ((cases[i].extra == NULL && ai->wszCNGExtraAlgid == NULL) ||
               (cases[i].extra != NULL && ai->wszCNGExtraAlgid != NULL && wcscmp(ai->wszCNGExtraAlgid, cases[i].extra) == 0)),
              "CryptXmlFindAlgorithmInfo %ls got cng=%ls extra=%ls",
              cases[i].name, ai && ai->wszCNGAlgid ? ai->wszCNGAlgid : L"(null)",
              ai && ai->wszCNGExtraAlgid ? ai->wszCNGExtraAlgid : L"(null)");
    }

    /* Redundant xmlns on <Object> stripped in CryptXmlEncode (exact 563 bytes matching Win11 26100) */
    static const char obj_xml[] = "<Object Id=\"obj1\" xmlns=\"http://www.w3.org/2000/09/xmldsig#\">payload42</Object>";
    static const BYTE secret[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    T_CXML_ALG dig = { sizeof(T_CXML_ALG), L"http://www.w3.org/2001/04/xmlenc#sha256", {0,0,NULL} };
    T_CXML_ALG c14n = { sizeof(T_CXML_ALG), L"http://www.w3.org/TR/2001/REC-xml-c14n-20010315", {0,0,NULL} };
    T_CXML_ALG sm = { sizeof(T_CXML_ALG), L"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", {0,0,NULL} };
    T_CXML_BLOB objb = { 1, (ULONG)(sizeof(obj_xml) - 1), (BYTE *)obj_xml };
    T_HCRYPTXML hsig = NULL, href = NULL, hdec = NULL;
    T_XBUF xb;
    memset(&xb, 0, sizeof(xb));
    CHECK(p_CryptXmlOpenToEncode(NULL, 0, L"sig1", NULL, 0, NULL, &hsig) == S_OK && hsig, "CryptXmlOpenToEncode");
    if (hsig) {
        CHECK(p_CryptXmlAddObject(hsig, 0, NULL, 0, &objb, NULL) == S_OK, "CryptXmlAddObject");
        CHECK(p_CryptXmlCreateReference(hsig, 0, L"ref1", L"#obj1", NULL, &dig, 0, NULL, &href) == S_OK, "CryptXmlCreateReference");
        CHECK(p_CryptXmlSetHMACSecret(hsig, secret, sizeof(secret)) == S_OK, "CryptXmlSetHMACSecret");
        CHECK(p_CryptXmlSign(hsig, 0, 0, 0, 0, NULL, &sm, &c14n) == S_OK, "CryptXmlSign");
        CHECK(p_CryptXmlEncode(hsig, 1, NULL, 0, &xb, xbuf_write) == S_OK, "CryptXmlEncode");
        p_CryptXmlClose(hsig);
        CHECK(xb.len == 563u, "CryptXmlEncode len=%lu want 563", (unsigned long)xb.len);
        CHECK(strstr((const char *)xb.buf, "<Object Id=\"obj1\">payload42</Object>") != NULL,
              "CryptXmlEncode stripped redundant xmldsig xmlns on <Object>");
        T_CXML_BLOB decb = { 1, xb.len, xb.buf };
        CHECK(p_CryptXmlOpenToDecode(NULL, 0, NULL, 0, &decb, &hdec) == S_OK && hdec, "CryptXmlOpenToDecode");
        if (hdec) {
            T_CXML_STATUS st = { sizeof(T_CXML_STATUS), 0, 0 };
            CHECK(p_CryptXmlGetStatus(hdec, &st) == S_OK && st.dwErrorStatus == 1u && st.dwInfoStatus == 0u,
                  "CryptXmlGetStatus %lu/%lu", (unsigned long)st.dwErrorStatus, (unsigned long)st.dwInfoStatus);
            p_CryptXmlClose(hdec);
        }
    }
}

/* ---- 3. wintrust.dll ---- */
static jmp_buf g_av_jb;
static volatile LONG g_av_armed;
static volatile DWORD g_av_code;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_av_armed && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_armed = 0;
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_wintrust(void)
{
    HMODULE m = LoadLibraryA("wintrust.dll");
    CHECK(m != NULL, "LoadLibrary(wintrust.dll)");
    if (!m) return;

    LONG (WINAPI *p_WinVerifyTrust)(HWND, GUID *, LPVOID) = NULL;
    HANDLE (WINAPI *p_CryptCATOpen)(LPWSTR, DWORD, ULONG_PTR, DWORD, DWORD) = NULL;
    BOOL (WINAPI *p_CryptCATClose)(HANDLE) = NULL;
    LOAD(m, WinVerifyTrust); LOAD(m, CryptCATOpen); LOAD(m, CryptCATClose);
    CHECK(p_WinVerifyTrust && p_CryptCATOpen && p_CryptCATClose, "wintrust exports");
    if (!p_WinVerifyTrust || !p_CryptCATOpen || !p_CryptCATClose) return;

    /* CryptCATOpen(CRYPTCAT_OPEN_EXISTING) on non-catalog binary file -> INVALID_HANDLE_VALUE + ERROR_INVALID_DATA (13) */
    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    _snwprintf(path, MAX_PATH, L"%lsw1144_not_a_cat.bin", tmp);
    HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh != INVALID_HANDLE_VALUE) {
        BYTE junk[64];
        DWORD wr = 0;
        for (int i = 0; i < 64; i++) junk[i] = (BYTE)(i * 37 + 13);
        WriteFile(fh, junk, sizeof(junk), &wr, NULL);
        CloseHandle(fh);
    }
    SetLastError(0);
    HANDLE hcat = p_CryptCATOpen(path, 4 /* CRYPTCAT_OPEN_EXISTING */, 0, 0, 0);
    CHECK(hcat == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_DATA,
          "CryptCATOpen(non-cat) h=%p gle=%lu want 13", hcat, (unsigned long)GetLastError());
    if (hcat != INVALID_HANDLE_VALUE && hcat != NULL) p_CryptCATClose(hcat);
    DeleteFileW(path);

    /* Missing file -> ERROR_FILE_NOT_FOUND (2) */
    _snwprintf(path, MAX_PATH, L"%lsw1144_missing_cat_999.cat", tmp);
    DeleteFileW(path);
    SetLastError(0);
    hcat = p_CryptCATOpen(path, 4, 0, 0, 0);
    CHECK(hcat == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "CryptCATOpen(missing) gle=%lu want 2", (unsigned long)GetLastError());

    /* WinVerifyTrust(..., NULL) raises EXCEPTION_ACCESS_VIOLATION (0xC0000005) */
    GUID act = { 0x00aac56bu, 0xcd44u, 0x11d0u, { 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
    PVOID veh = AddVectoredExceptionHandler(1, av_veh);
    g_av_code = 0;
    if (setjmp(g_av_jb) == 0) {
        g_av_armed = 1;
        p_WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &act, NULL);
        g_av_armed = 0;
    }
    RemoveVectoredExceptionHandler(veh);
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "WinVerifyTrust(NULL) exc=0x%08lx want C0000005", (unsigned long)g_av_code);
}

/* ---- 4. wevtapi.dll ---- */
static void test_wevtapi(void)
{
    HMODULE m = LoadLibraryA("wevtapi.dll");
    CHECK(m != NULL, "LoadLibrary(wevtapi.dll)");
    if (!m) return;

    HANDLE (WINAPI *p_EvtCreateBookmark)(LPCWSTR) = NULL;
    BOOL (WINAPI *p_EvtRender)(HANDLE, HANDLE, DWORD, DWORD, PVOID, PDWORD, PDWORD) = NULL;
    HANDLE (WINAPI *p_EvtOpenPublisherMetadata)(HANDLE, LPCWSTR, LPCWSTR, LCID, DWORD) = NULL;
    BOOL (WINAPI *p_EvtClose)(HANDLE) = NULL;
    LOAD(m, EvtCreateBookmark); LOAD(m, EvtRender); LOAD(m, EvtOpenPublisherMetadata); LOAD(m, EvtClose);
    CHECK(p_EvtCreateBookmark && p_EvtRender && p_EvtOpenPublisherMetadata && p_EvtClose, "wevtapi exports");
    if (!p_EvtCreateBookmark || !p_EvtRender || !p_EvtOpenPublisherMetadata || !p_EvtClose) return;

    static const struct { const WCHAR *in_xml; DWORD want_bytes; uint32_t want_hash; } bms[3] = {
        { NULL, 64u, 0x599D5625u },
        { L"<BookmarkList><Bookmark Channel='Application' RecordId='42' IsCurrent='true'/></BookmarkList>", 200u, 0x00BB79F4u },
        { L"<BookmarkList><Bookmark Channel='System' RecordId='7' IsCurrent='false'/></BookmarkList>", 154u, 0xDA100ADAu },
    };
    for (int i = 0; i < 3; i++) {
        HANDLE h = p_EvtCreateBookmark(bms[i].in_xml);
        CHECK(h != NULL, "EvtCreateBookmark[%d]", i);
        if (!h) continue;
        WCHAR out[256];
        DWORD used = 0, pcnt = 99;
        SetLastError(0);
        CHECK(!p_EvtRender(NULL, h, 2 /* EvtRenderBookmark */, 8, out, &used, &pcnt) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && used == bms[i].want_bytes,
              "EvtRender[%d] small buf used=%lu want %lu gle=%lu", i, (unsigned long)used,
              (unsigned long)bms[i].want_bytes, (unsigned long)GetLastError());
        memset(out, 0, sizeof(out));
        used = 0; pcnt = 99;
        CHECK(p_EvtRender(NULL, h, 2, sizeof(out), out, &used, &pcnt) &&
              used == bms[i].want_bytes && fnv1a(out, used) == bms[i].want_hash,
              "EvtRender[%d] used=%lu hash=%08lX want %lu/%08lX", i, (unsigned long)used,
              (unsigned long)fnv1a(out, used), (unsigned long)bms[i].want_bytes, (unsigned long)bms[i].want_hash);
        p_EvtClose(h);
    }

    SetLastError(0);
    CHECK(p_EvtCreateBookmark(L"<BrokenXml") == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "EvtCreateBookmark(malformed) gle=%lu want 87", (unsigned long)GetLastError());

    SetLastError(0);
    HANDLE pm = p_EvtOpenPublisherMetadata(NULL, L"SW96-NoSuchPublisher-999", NULL, 0x0409, 0);
    CHECK(pm == NULL && GetLastError() == ERROR_FILE_NOT_FOUND,
          "EvtOpenPublisherMetadata(missing) gle=%lu want 2", (unsigned long)GetLastError());

    SetLastError(0);
    pm = p_EvtOpenPublisherMetadata(NULL, L"", NULL, 0x0409, 0);
    CHECK(pm != NULL && GetLastError() == 0,
          "EvtOpenPublisherMetadata(empty) pm=%p gle=%lu", pm, (unsigned long)GetLastError());
    if (pm) p_EvtClose(pm);
}

/* ---- 5. tdh.dll ---- */
static void test_tdh(void)
{
    HMODULE m = LoadLibraryA("tdh.dll");
    CHECK(m != NULL, "LoadLibrary(tdh.dll)");
    if (!m) return;

    ULONG (WINAPI *p_TdhFormatProperty)(void *, void *, ULONG, USHORT, USHORT, USHORT, USHORT, PBYTE, PULONG, PWCHAR, PUSHORT) = NULL;
    LOAD(m, TdhFormatProperty);
    CHECK(p_TdhFormatProperty != NULL, "TdhFormatProperty export");
    if (!p_TdhFormatProperty) return;

    BYTE tei[128];
    memset(tei, 0, sizeof(tei));
    WCHAR out[64];
    ULONG out_sz;
    USHORT consumed;

    /* Uppercase HEXINT32 */
    uint32_t hv = 0xAB25u;
    out_sz = sizeof(out); consumed = 0; memset(out, 0, sizeof(out));
    CHECK(p_TdhFormatProperty(tei, NULL, 8, 20 /* HEXINT32 */, 18 /* HEXINT32 */, 4, 4, (PBYTE)&hv, &out_sz, out, &consumed) == ERROR_SUCCESS &&
          consumed == 4 && wcscmp(out, L"0xAB25") == 0,
          "TdhFormatProperty HEXINT32 got '%ls'", out);

    /* Uppercase HEXINT64 */
    uint64_t hv64 = 0x1234ABCDULL;
    out_sz = sizeof(out); consumed = 0; memset(out, 0, sizeof(out));
    CHECK(p_TdhFormatProperty(tei, NULL, 8, 21 /* HEXINT64 */, 19 /* HEXINT64 */, 8, 8, (PBYTE)&hv64, &out_sz, out, &consumed) == ERROR_SUCCESS &&
          consumed == 8 && wcscmp(out, L"0x1234ABCD") == 0,
          "TdhFormatProperty HEXINT64 got '%ls'", out);

    /* UNICODESTRING with PropertyLength=sizeof(wstr)=14 WCHARs (28 bytes > 14 bytes UserDataLength) -> ERROR_BUFFER_OVERFLOW (111) */
    static const WCHAR wstr[] = L"TdhStr";
    out_sz = 64; consumed = 99; memset(out, 0, sizeof(out));
    ULONG r = p_TdhFormatProperty(tei, NULL, 8, 1 /* UNICODESTRING */, 1 /* STRING */,
                                  (USHORT)sizeof(wstr), (USHORT)sizeof(wstr), (PBYTE)wstr, &out_sz, out, &consumed);
    CHECK(r == ERROR_BUFFER_OVERFLOW && consumed == 0,
          "TdhFormatProperty UNICODESTRING prop_len=14 WCHARs r=%lu c=%u want 111/0", (unsigned long)r, (unsigned)consumed);

    /* UNICODESTRING with PropertyLength=7 WCHARs (14 bytes == UserDataLength) -> SUCCESS */
    out_sz = sizeof(out); consumed = 0; memset(out, 0, sizeof(out));
    r = p_TdhFormatProperty(tei, NULL, 8, 1, 1, 7, (USHORT)sizeof(wstr), (PBYTE)wstr, &out_sz, out, &consumed);
    CHECK(r == ERROR_SUCCESS && consumed == (USHORT)sizeof(wstr) && wcscmp(out, L"TdhStr") == 0,
          "TdhFormatProperty UNICODESTRING prop_len=7 WCHARs r=%lu c=%u '%ls'", (unsigned long)r, (unsigned)consumed, out);

    /* UNICODESTRING with PropertyLength=0 (NUL-terminated) -> SUCCESS */
    out_sz = sizeof(out); consumed = 0; memset(out, 0, sizeof(out));
    r = p_TdhFormatProperty(tei, NULL, 8, 1, 1, 0, (USHORT)sizeof(wstr), (PBYTE)wstr, &out_sz, out, &consumed);
    CHECK(r == ERROR_SUCCESS && consumed == (USHORT)sizeof(wstr) && wcscmp(out, L"TdhStr") == 0,
          "TdhFormatProperty UNICODESTRING prop_len=0 r=%lu c=%u '%ls'", (unsigned long)r, (unsigned)consumed, out);
}

/* ---- 6. dcomp.dll ---- */
typedef struct { const void **vtbl; } T_COM;
typedef ULONG (STDMETHODCALLTYPE *T_Rel)(void *);

static void test_dcomp(void)
{
    HMODULE m = LoadLibraryA("dcomp.dll");
    CHECK(m != NULL, "LoadLibrary(dcomp.dll)");
    if (!m) return;

    HRESULT (WINAPI *p_DCompositionCreateDevice3)(void *, const GUID *, void **) = NULL;
    HRESULT (WINAPI *p_DCompositionCreateSurfaceHandle)(DWORD, SECURITY_ATTRIBUTES *, HANDLE *) = NULL;
    LOAD(m, DCompositionCreateDevice3); LOAD(m, DCompositionCreateSurfaceHandle);
    CHECK(p_DCompositionCreateDevice3 && p_DCompositionCreateSurfaceHandle, "dcomp exports");
    if (!p_DCompositionCreateDevice3 || !p_DCompositionCreateSurfaceHandle) return;

    static const GUID iid_dev2    = { 0x75F6468Du, 0x1B8Eu, 0x447Cu, { 0x9B,0xC6,0x75,0xFE,0xA8,0x0B,0x5B,0x25 } };
    static const GUID iid_dev3    = { 0x0987CB06u, 0xF916u, 0x48BFu, { 0x8D,0x35,0xCE,0x76,0x41,0x78,0x1B,0xD9 } };
    static const GUID iid_desktop = { 0x5F4633FEu, 0x1E08u, 0x4CB8u, { 0x8C,0x75,0xCE,0x24,0x33,0x3F,0x56,0x02 } };

    void *p = (void *)(uintptr_t)0xdead;
    HRESULT hr = p_DCompositionCreateDevice3(NULL, &iid_dev3, &p);
    CHECK(hr == E_NOINTERFACE && p == NULL, "DCompositionCreateDevice3(NULL, dev3) hr=0x%08lx p=%p", (unsigned long)hr, p);

    p = (void *)(uintptr_t)0xdead;
    hr = p_DCompositionCreateDevice3(NULL, &iid_dev2, &p);
    CHECK(hr == E_NOINTERFACE && p == NULL, "DCompositionCreateDevice3(NULL, dev2) hr=0x%08lx p=%p", (unsigned long)hr, p);

    p = NULL;
    hr = p_DCompositionCreateDevice3(NULL, &iid_desktop, &p);
    CHECK(hr == S_OK && p != NULL, "DCompositionCreateDevice3(NULL, desktop) hr=0x%08lx", (unsigned long)hr);
    if (p) ((T_Rel)((T_COM *)p)->vtbl[2])(p);

    HANDLE sh = (HANDLE)(uintptr_t)0xdead;
    hr = p_DCompositionCreateSurfaceHandle(0xFFFF0000u, NULL, &sh);
    CHECK(hr == (HRESULT)0xD0000061u && sh == NULL,
          "DCompositionCreateSurfaceHandle(0xFFFF0000) hr=0x%08lx sh=%p", (unsigned long)hr, sh);

    sh = (HANDLE)(uintptr_t)0xdead;
    hr = p_DCompositionCreateSurfaceHandle(0x01000000u /* ACCESS_SYSTEM_SECURITY */, NULL, &sh);
    CHECK(hr == (HRESULT)0xD0000061u && sh == NULL,
          "DCompositionCreateSurfaceHandle(ACCESS_SYSTEM_SECURITY) hr=0x%08lx", (unsigned long)hr);

    sh = NULL;
    hr = p_DCompositionCreateSurfaceHandle(0x0100u, NULL, &sh);
    CHECK(hr == E_INVALIDARG && sh == NULL, "DCompositionCreateSurfaceHandle(0x100) hr=0x%08lx", (unsigned long)hr);

    sh = NULL;
    hr = p_DCompositionCreateSurfaceHandle(0x0003u, NULL, &sh);
    CHECK(hr == S_OK && sh != NULL, "DCompositionCreateSurfaceHandle(ALL_ACCESS) hr=0x%08lx", (unsigned long)hr);
    if (sh) CloseHandle(sh);
}

/* ---- 7. d3d10.dll ---- */
static void test_d3d10(void)
{
    HMODULE m = LoadLibraryA("d3d10.dll");
    CHECK(m != NULL, "LoadLibrary(d3d10.dll)");
    if (!m) return;

    HRESULT (WINAPI *p_D3D10CreateDevice)(void *, UINT, HMODULE, UINT, UINT, void **) = NULL;
    LOAD(m, D3D10CreateDevice);
    CHECK(p_D3D10CreateDevice != NULL, "D3D10CreateDevice export");
    if (!p_D3D10CreateDevice) return;

    void *dev = (void *)(uintptr_t)0xdead;
    HRESULT hr = p_D3D10CreateDevice(NULL, 2 /* D3D10_DRIVER_TYPE_NULL */, NULL, 0, 0xDEADu, &dev);
    CHECK(hr == E_INVALIDARG && dev == NULL, "D3D10CreateDevice(NULL, bad SDK) hr=0x%08lx", (unsigned long)hr);

    /* D3D10_DRIVER_TYPE_NULL must NOT fail with DXGI_ERROR_UNSUPPORTED (0x887A0004);
     * if DXVK's d3d10core.dll is present, both flags=0 and flags=0xFFFF0000 must succeed. */
    HMODULE core = LoadLibraryA("d3d10core.dll");
    dev = NULL;
    hr = p_D3D10CreateDevice(NULL, 2 /* D3D10_DRIVER_TYPE_NULL */, NULL, 0, 29 /* D3D10_SDK_VERSION */, &dev);
    if (core) {
        CHECK(hr == S_OK && dev != NULL, "D3D10CreateDevice(NULL, flags=0) hr=0x%08lx dev=%p", (unsigned long)hr, dev);
        if (dev) ((T_Rel)((T_COM *)dev)->vtbl[2])(dev);
    } else {
        CHECK(hr != (HRESULT)0x887A0004u, "D3D10CreateDevice(NULL, flags=0) got DXGI_ERROR_UNSUPPORTED");
    }

    dev = NULL;
    hr = p_D3D10CreateDevice(NULL, 2 /* D3D10_DRIVER_TYPE_NULL */, NULL, 0xFFFF0000u, 29, &dev);
    if (core) {
        CHECK(hr == S_OK && dev != NULL, "D3D10CreateDevice(NULL, flags=0xFFFF0000) hr=0x%08lx dev=%p", (unsigned long)hr, dev);
        if (dev) ((T_Rel)((T_COM *)dev)->vtbl[2])(dev);
        FreeLibrary(core);
    } else {
        CHECK(hr != (HRESULT)0x887A0004u, "D3D10CreateDevice(NULL, flags=0xFFFF0000) got DXGI_ERROR_UNSUPPORTED");
    }
}

int main(void)
{
    test_msasn1();
    test_cryptxml();
    test_wintrust();
    test_wevtapi();
    test_tdh();
    test_dcomp();
    test_d3d10();
    if (g_fails) {
        printf("WAVE_1144 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1144 OK\n");
    return 0;
}
