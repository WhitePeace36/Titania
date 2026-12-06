/*
 * msasn1.dll + mssign32.dll tests:
 *  - MSASN1 module/encoder/decoder/world lifecycle & options
 *  - BER/DER/CER primitive encode/decode round-trips (all types, explicit tags,
 *    indefinite length, CER chunking, DER SET OF canonical block sorting)
 *  - ASN1_Encode / ASN1_Decode with guest PDU callbacks
 *  - Malformed/truncated/deep-nesting input rejection
 *  - ASN1intx_* arithmetic/conversion and ASN1*_cmp helpers
 *  - MSSIGN32 MS-PVK unencrypted + RC4/SHA1-PBKDF1 encrypted round-trips (W/A/file/memory),
 *    PvkPrivateKeyAcquireContextFromMemory/ReleaseContext, PvkGetCryptProv/PvkFreeCryptProv,
 *    GetCryptProvFromCert/FreeCryptProvFromCert, SpcGetCertFromKey,
 *    SignerSignEx/SignerFreeSignerContext + CryptQueryObject verification,
 *    SignerCreateTimeStampRequest, and SignError.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <msasn1.h>
#include <msber.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define LOAD_FN(mod, ret, name, args) \
    typedef ret (WINAPI *pfn_##name) args; \
    pfn_##name fn_##name = (pfn_##name)GetProcAddress(mod, #name); \
    CHECK(fn_##name != NULL, "GetProcAddress(" #name ") failed")

/* ---- Guest PDU callbacks for ASN1_Encode / ASN1_Decode test ---- */
typedef struct TestPdu {
    ASN1int32_t num;
    ASN1octetstring_t bytes;
    ASN1wstring_t text;
    ASN1objectidentifier2_t oid;
} TestPdu;

static int (WINAPI *g_EncExplicitTag)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t *);
static int (WINAPI *g_EncEndOfContents)(ASN1encoding_t, ASN1uint32_t);
static int (WINAPI *g_EncS32)(ASN1encoding_t, ASN1uint32_t, ASN1int32_t);
static int (WINAPI *g_EncOctetString)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *);
static int (WINAPI *g_EncUTF8String)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, WCHAR *);
static int (WINAPI *g_EncOid2)(ASN1encoding_t, ASN1uint32_t, ASN1objectidentifier2_t *);

static int (WINAPI *g_DecExplicitTag)(ASN1decoding_t, ASN1uint32_t, ASN1decoding_t *, ASN1octet_t **);
static int (WINAPI *g_DecEndOfContents)(ASN1decoding_t, ASN1decoding_t, ASN1octet_t *);
static int (WINAPI *g_DecS32)(ASN1decoding_t, ASN1uint32_t, ASN1int32_t *);
static int (WINAPI *g_DecOctetString)(ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t *);
static int (WINAPI *g_DecUTF8String)(ASN1decoding_t, ASN1uint32_t, ASN1wstring_t *);
static int (WINAPI *g_DecOid2)(ASN1decoding_t, ASN1uint32_t, ASN1objectidentifier2_t *);

static void (WINAPI *g_OctetFree)(ASN1octetstring_t *);
static void (WINAPI *g_Utf8Free)(ASN1wstring_t *);
static int g_free_cb_called;

static ASN1int32_t WINAPI enc_test_pdu(ASN1encoding_t enc, ASN1uint32_t tag, void *data)
{
    TestPdu *p = (TestPdu *)data;
    ASN1uint32_t off = 0;
    if (!g_EncExplicitTag(enc, tag ? tag : 0x10u, &off)) return 0;
    if (!g_EncS32(enc, 0x02u, p->num)) return 0;
    if (!g_EncOctetString(enc, 0x04u, p->bytes.length, p->bytes.value)) return 0;
    if (!g_EncUTF8String(enc, 0x0Cu, p->text.length, p->text.value)) return 0;
    if (!g_EncOid2(enc, 0x06u, &p->oid)) return 0;
    return g_EncEndOfContents(enc, off);
}

static ASN1int32_t WINAPI dec_test_pdu(ASN1decoding_t dec, ASN1uint32_t tag, void *data)
{
    TestPdu *p = (TestPdu *)data;
    ASN1decoding_t dd = NULL;
    ASN1octet_t *di = NULL;
    if (!g_DecExplicitTag(dec, tag ? tag : 0x10u, &dd, &di)) return 0;
    if (!g_DecS32(dd, 0x02u, &p->num)) return 0;
    if (!g_DecOctetString(dd, 0x04u, &p->bytes)) return 0;
    if (!g_DecUTF8String(dd, 0x0Cu, &p->text)) return 0;
    if (!g_DecOid2(dd, 0x06u, &p->oid)) return 0;
    return g_DecEndOfContents(dec, dd, di);
}

static void WINAPI free_test_pdu(void *data)
{
    TestPdu *p = (TestPdu *)data;
    g_free_cb_called++;
    g_OctetFree(&p->bytes);
    g_Utf8Free(&p->text);
}

static void test_msasn1(void)
{
    HMODULE h = LoadLibraryA("msasn1.dll");
    CHECK(h != NULL, "LoadLibraryA(msasn1.dll)");
    if (!h) return;

    LOAD_FN(h, ASN1module_t, ASN1_CreateModule, (ASN1uint32_t, ASN1encodingrule_e, ASN1uint32_t, ASN1uint32_t, const ASN1GenericFun_t[], const ASN1GenericFun_t[], const ASN1FreeFun_t[], const ASN1uint32_t[], ASN1magic_t));
    LOAD_FN(h, void, ASN1_CloseModule, (ASN1module_t));
    LOAD_FN(h, ASN1error_e, ASN1_CreateEncoder, (ASN1module_t, ASN1encoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1encoding_t));
    LOAD_FN(h, void, ASN1_CloseEncoder, (ASN1encoding_t));
    LOAD_FN(h, void, ASN1_CloseEncoder2, (ASN1encoding_t));
    LOAD_FN(h, ASN1error_e, ASN1_Encode, (ASN1encoding_t, void *, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *, ASN1uint32_t));
    LOAD_FN(h, void, ASN1_FreeEncoded, (ASN1encoding_t, void *));
    LOAD_FN(h, ASN1error_e, ASN1_CreateDecoder, (ASN1module_t, ASN1decoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1decoding_t));
    LOAD_FN(h, ASN1error_e, ASN1_CreateDecoderEx, (ASN1module_t, ASN1decoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1decoding_t, ASN1uint32_t));
    LOAD_FN(h, void, ASN1_CloseDecoder, (ASN1decoding_t));
    LOAD_FN(h, ASN1error_e, ASN1_Decode, (ASN1decoding_t, void **, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *, ASN1uint32_t));
    LOAD_FN(h, void, ASN1_FreeDecoded, (ASN1decoding_t, void *, ASN1uint32_t));
    LOAD_FN(h, ASN1error_e, ASN1_SetEncoderOption, (ASN1encoding_t, ASN1optionparam_t *));
    LOAD_FN(h, ASN1error_e, ASN1_GetEncoderOption, (ASN1encoding_t, ASN1optionparam_t *));
    LOAD_FN(h, ASN1error_e, ASN1_SetDecoderOption, (ASN1decoding_t, ASN1optionparam_t *));
    LOAD_FN(h, ASN1error_e, ASN1_GetDecoderOption, (ASN1decoding_t, ASN1optionparam_t *));
    LOAD_FN(h, ASN1error_e, ASN1_CreateWorld, (ASN1module_t, void **));
    LOAD_FN(h, void, ASN1_CloseWorld, (void *));

    LOAD_FN(h, ASN1error_e, ASN1EncSetError, (ASN1encoding_t, ASN1error_e));
    LOAD_FN(h, ASN1error_e, ASN1DecSetError, (ASN1decoding_t, ASN1error_e));
    LOAD_FN(h, void *, ASN1EncAlloc, (ASN1encoding_t, ASN1uint32_t));
    LOAD_FN(h, void *, ASN1EncRealloc, (ASN1encoding_t, void *, ASN1uint32_t));
    LOAD_FN(h, void, ASN1EncFree, (ASN1encoding_t, void *));
    LOAD_FN(h, void *, ASN1DecAlloc, (ASN1decoding_t, ASN1uint32_t));
    LOAD_FN(h, void *, ASN1DecRealloc, (ASN1decoding_t, void *, ASN1uint32_t));
    LOAD_FN(h, void, ASN1DecFree, (ASN1decoding_t, void *));
    LOAD_FN(h, void, ASN1Free, (void *));
    LOAD_FN(h, void, ASN1DecAbort, (ASN1decoding_t));
    LOAD_FN(h, void, ASN1EncAbort, (ASN1encoding_t));
    LOAD_FN(h, void, ASN1DecDone, (ASN1decoding_t));
    LOAD_FN(h, void, ASN1EncDone, (ASN1encoding_t));

    LOAD_FN(h, int, ASN1BEREncTag, (ASN1encoding_t, ASN1uint32_t));
    LOAD_FN(h, int, ASN1BEREncLength, (ASN1encoding_t, ASN1uint32_t));
    LOAD_FN(h, int, ASN1BEREncExplicitTag, (ASN1encoding_t, ASN1uint32_t, ASN1uint32_t *));
    LOAD_FN(h, int, ASN1BEREncEndOfContents, (ASN1encoding_t, ASN1uint32_t));
    LOAD_FN(h, int, ASN1BEREncCheck, (ASN1encoding_t, ASN1uint32_t));
    LOAD_FN(h, int, ASN1BEREncFlush, (ASN1encoding_t));
    LOAD_FN(h, int, ASN1BEREncBool, (ASN1encoding_t, ASN1uint32_t, ASN1bool_t));
    LOAD_FN(h, int, ASN1BEREncS32, (ASN1encoding_t, ASN1uint32_t, ASN1int32_t));
    LOAD_FN(h, int, ASN1BEREncU32, (ASN1encoding_t, ASN1uint32_t, ASN1uint32_t));
    LOAD_FN(h, int, ASN1BEREncSX, (ASN1encoding_t, ASN1uint32_t, ASN1intx_t *));
    LOAD_FN(h, int, ASN1BEREncDouble, (ASN1encoding_t, ASN1uint32_t, double));
    LOAD_FN(h, int, ASN1BEREncNull, (ASN1encoding_t, ASN1uint32_t));
    LOAD_FN(h, int, ASN1BEREncRemoveZeroBits, (ASN1uint32_t *, ASN1octet_t *));
    LOAD_FN(h, int, ASN1BEREncBitString, (ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *));
    LOAD_FN(h, int, ASN1BEREncOctetString, (ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *));
    LOAD_FN(h, int, ASN1BEREncCharString, (ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1char_t *));
    LOAD_FN(h, int, ASN1BEREncChar16String, (ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1char16_t *));
    LOAD_FN(h, int, ASN1BEREncChar32String, (ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1char32_t *));
    LOAD_FN(h, int, ASN1BEREncMultibyteString, (ASN1encoding_t, ASN1uint32_t, ASN1charstring_t *));
    LOAD_FN(h, int, ASN1BEREncZeroMultibyteString, (ASN1encoding_t, ASN1uint32_t, ASN1ztcharstring_t));
    LOAD_FN(h, int, ASN1BEREncObjectIdentifier, (ASN1encoding_t, ASN1uint32_t, ASN1objectidentifier_t *));
    LOAD_FN(h, int, ASN1BEREncObjectIdentifier2, (ASN1encoding_t, ASN1uint32_t, ASN1objectidentifier2_t *));
    LOAD_FN(h, int, ASN1BEREncEoid, (ASN1encoding_t, ASN1uint32_t, ASN1encodedOID_t *));
    LOAD_FN(h, int, ASN1BERDotVal2Eoid, (ASN1encoding_t, char *, ASN1encodedOID_t *));
    LOAD_FN(h, int, ASN1BEREoid2DotVal, (ASN1decoding_t, ASN1encodedOID_t *, char **));
    LOAD_FN(h, void, ASN1BEREoid_free, (ASN1encodedOID_t *));
    LOAD_FN(h, int, ASN1BEREncGeneralizedTime, (ASN1encoding_t, ASN1uint32_t, ASN1generalizedtime_t *));
    LOAD_FN(h, int, ASN1BEREncUTCTime, (ASN1encoding_t, ASN1uint32_t, ASN1utctime_t *));
    LOAD_FN(h, int, ASN1BEREncOpenType, (ASN1encoding_t, ASN1open_t *));
    LOAD_FN(h, int, ASN1BEREncUTF8String, (ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, WCHAR *));
    LOAD_FN(h, int, ASN1CEREncOctetString, (ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *));
    LOAD_FN(h, int, ASN1CEREncBitString, (ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *));
    LOAD_FN(h, int, ASN1CEREncGeneralizedTime, (ASN1encoding_t, ASN1uint32_t, ASN1generalizedtime_t *));
    LOAD_FN(h, int, ASN1CEREncUTCTime, (ASN1encoding_t, ASN1uint32_t, ASN1utctime_t *));
    LOAD_FN(h, int, ASN1CEREncBeginBlk, (ASN1encoding_t, ASN1blocktype_e, void **));
    LOAD_FN(h, int, ASN1CEREncNewBlkElement, (void *, ASN1encoding_t *));
    LOAD_FN(h, int, ASN1CEREncFlushBlkElement, (void *));
    LOAD_FN(h, int, ASN1CEREncEndBlk, (void *));

    LOAD_FN(h, int, ASN1BERDecTag, (ASN1decoding_t, ASN1uint32_t, ASN1uint32_t *));
    LOAD_FN(h, int, ASN1BERDecPeekTag, (ASN1decoding_t, ASN1uint32_t *));
    LOAD_FN(h, int, ASN1BERDecLength, (ASN1decoding_t, ASN1uint32_t *, ASN1uint32_t *));
    LOAD_FN(h, int, ASN1BERDecExplicitTag, (ASN1decoding_t, ASN1uint32_t, ASN1decoding_t *, ASN1octet_t **));
    LOAD_FN(h, int, ASN1BERDecEndOfContents, (ASN1decoding_t, ASN1decoding_t, ASN1octet_t *));
    LOAD_FN(h, int, ASN1BERDecNotEndOfContents, (ASN1decoding_t, ASN1octet_t *));
    LOAD_FN(h, int, ASN1BERDecSkip, (ASN1decoding_t));
    LOAD_FN(h, int, ASN1BERDecFlush, (ASN1decoding_t));
    LOAD_FN(h, int, ASN1BERDecCheck, (ASN1decoding_t, ASN1uint32_t));
    LOAD_FN(h, int, ASN1BERDecBool, (ASN1decoding_t, ASN1uint32_t, ASN1bool_t *));
    LOAD_FN(h, int, ASN1BERDecS8Val, (ASN1decoding_t, ASN1uint32_t, ASN1int8_t *));
    LOAD_FN(h, int, ASN1BERDecU8Val, (ASN1decoding_t, ASN1uint32_t, ASN1uint8_t *));
    LOAD_FN(h, int, ASN1BERDecS16Val, (ASN1decoding_t, ASN1uint32_t, ASN1int16_t *));
    LOAD_FN(h, int, ASN1BERDecU16Val, (ASN1decoding_t, ASN1uint32_t, ASN1uint16_t *));
    LOAD_FN(h, int, ASN1BERDecS32Val, (ASN1decoding_t, ASN1uint32_t, ASN1int32_t *));
    LOAD_FN(h, int, ASN1BERDecU32Val, (ASN1decoding_t, ASN1uint32_t, ASN1uint32_t *));
    LOAD_FN(h, int, ASN1BERDecSXVal, (ASN1decoding_t, ASN1uint32_t, ASN1intx_t *));
    LOAD_FN(h, int, ASN1BERDecDouble, (ASN1decoding_t, ASN1uint32_t, double *));
    LOAD_FN(h, int, ASN1BERDecNull, (ASN1decoding_t, ASN1uint32_t));
    LOAD_FN(h, int, ASN1BERDecBitString, (ASN1decoding_t, ASN1uint32_t, ASN1bitstring_t *));
    LOAD_FN(h, int, ASN1BERDecBitString2, (ASN1decoding_t, ASN1uint32_t, ASN1bitstring_t *));
    LOAD_FN(h, int, ASN1BERDecOctetString, (ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t *));
    LOAD_FN(h, int, ASN1BERDecOctetString2, (ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t *));
    LOAD_FN(h, int, ASN1BERDecCharString, (ASN1decoding_t, ASN1uint32_t, ASN1charstring_t *));
    LOAD_FN(h, int, ASN1BERDecChar16String, (ASN1decoding_t, ASN1uint32_t, ASN1char16string_t *));
    LOAD_FN(h, int, ASN1BERDecChar32String, (ASN1decoding_t, ASN1uint32_t, ASN1char32string_t *));
    LOAD_FN(h, int, ASN1BERDecMultibyteString, (ASN1decoding_t, ASN1uint32_t, ASN1charstring_t *));
    LOAD_FN(h, int, ASN1BERDecZeroCharString, (ASN1decoding_t, ASN1uint32_t, ASN1ztcharstring_t *));
    LOAD_FN(h, int, ASN1BERDecZeroChar16String, (ASN1decoding_t, ASN1uint32_t, ASN1ztchar16string_t *));
    LOAD_FN(h, int, ASN1BERDecZeroChar32String, (ASN1decoding_t, ASN1uint32_t, ASN1ztchar32string_t *));
    LOAD_FN(h, int, ASN1BERDecZeroMultibyteString, (ASN1decoding_t, ASN1uint32_t, ASN1ztcharstring_t *));
    LOAD_FN(h, int, ASN1BERDecObjectIdentifier, (ASN1decoding_t, ASN1uint32_t, ASN1objectidentifier_t *));
    LOAD_FN(h, int, ASN1BERDecObjectIdentifier2, (ASN1decoding_t, ASN1uint32_t, ASN1objectidentifier2_t *));
    LOAD_FN(h, int, ASN1BERDecEoid, (ASN1decoding_t, ASN1uint32_t, ASN1encodedOID_t *));
    LOAD_FN(h, int, ASN1BERDecGeneralizedTime, (ASN1decoding_t, ASN1uint32_t, ASN1generalizedtime_t *));
    LOAD_FN(h, int, ASN1BERDecUTCTime, (ASN1decoding_t, ASN1uint32_t, ASN1utctime_t *));
    LOAD_FN(h, int, ASN1BERDecOpenType, (ASN1decoding_t, ASN1open_t *));
    LOAD_FN(h, int, ASN1BERDecOpenType2, (ASN1decoding_t, ASN1open_t *));
    LOAD_FN(h, int, ASN1BERDecUTF8String, (ASN1decoding_t, ASN1uint32_t, ASN1wstring_t *));

    LOAD_FN(h, int, ASN1bitstring_cmp, (ASN1bitstring_t *, ASN1bitstring_t *, int));
    LOAD_FN(h, int, ASN1octetstring_cmp, (ASN1octetstring_t *, ASN1octetstring_t *));
    LOAD_FN(h, int, ASN1objectidentifier_cmp, (ASN1objectidentifier_t *, ASN1objectidentifier_t *));
    LOAD_FN(h, int, ASN1objectidentifier2_cmp, (ASN1objectidentifier2_t *, ASN1objectidentifier2_t *));
    LOAD_FN(h, int, ASN1charstring_cmp, (ASN1charstring_t *, ASN1charstring_t *));
    LOAD_FN(h, int, ASN1char16string_cmp, (ASN1char16string_t *, ASN1char16string_t *));
    LOAD_FN(h, int, ASN1char32string_cmp, (ASN1char32string_t *, ASN1char32string_t *));
    LOAD_FN(h, int, ASN1ztcharstring_cmp, (ASN1ztcharstring_t, ASN1ztcharstring_t));
    LOAD_FN(h, int, ASN1ztchar16string_cmp, (ASN1ztchar16string_t, ASN1ztchar16string_t));
    LOAD_FN(h, int, ASN1ztchar32string_cmp, (ASN1ztchar32string_t, ASN1ztchar32string_t));
    LOAD_FN(h, int, ASN1open_cmp, (ASN1open_t *, ASN1open_t *));
    LOAD_FN(h, int, ASN1generalizedtime_cmp, (ASN1generalizedtime_t *, ASN1generalizedtime_t *));
    LOAD_FN(h, int, ASN1utctime_cmp, (ASN1utctime_t *, ASN1utctime_t *));
    LOAD_FN(h, int, ASN1intx_cmp, (ASN1intx_t *, ASN1intx_t *));
    LOAD_FN(h, void, ASN1intx_setuint32, (ASN1intx_t *, ASN1uint32_t));
    LOAD_FN(h, ASN1uint32_t, ASN1intx_uoctets, (ASN1intx_t *));
    LOAD_FN(h, void, ASN1intx_free, (ASN1intx_t *));
    LOAD_FN(h, void, ASN1intx_add, (ASN1intx_t *, ASN1intx_t *, ASN1intx_t *));
    LOAD_FN(h, void, ASN1intx_sub, (ASN1intx_t *, ASN1intx_t *, ASN1intx_t *));
    LOAD_FN(h, int, ASN1intx_dup, (ASN1intx_t *, ASN1intx_t *));
    LOAD_FN(h, unsigned long long, ASN1intx2uint64, (ASN1intx_t *));
    LOAD_FN(h, ASN1int32_t, ASN1intx2int32, (ASN1intx_t *));
    LOAD_FN(h, ASN1uint32_t, ASN1intx2uint32, (ASN1intx_t *));
    LOAD_FN(h, int, ASN1intxisuint32, (ASN1intx_t *));
    LOAD_FN(h, ASN1uint32_t, ASN1uint32_uoctets, (ASN1uint32_t));
    LOAD_FN(h, ASN1uint32_t, ASN1int32_octets, (ASN1int32_t));
    LOAD_FN(h, void, ASN1utf8string_free, (ASN1wstring_t *));
    LOAD_FN(h, void, ASN1bitstring_free, (ASN1bitstring_t *));
    LOAD_FN(h, void, ASN1octetstring_free, (ASN1octetstring_t *));
    LOAD_FN(h, void, ASN1objectidentifier_free, (ASN1objectidentifier_t *));
    LOAD_FN(h, void, ASN1charstring_free, (ASN1charstring_t *));
    LOAD_FN(h, void, ASN1char16string_free, (ASN1char16string_t *));
    LOAD_FN(h, void, ASN1char32string_free, (ASN1char32string_t *));
    LOAD_FN(h, void, ASN1ztcharstring_free, (ASN1ztcharstring_t));
    LOAD_FN(h, void, ASN1ztchar16string_free, (ASN1ztchar16string_t));
    LOAD_FN(h, void, ASN1ztchar32string_free, (ASN1ztchar32string_t));
    LOAD_FN(h, void, ASN1open_free, (ASN1open_t *));
    LOAD_FN(h, void, ASN1stringtable_free, (ASN1stringtable_t *));

    if (g_fails) return;

    g_EncExplicitTag = fn_ASN1BEREncExplicitTag;
    g_EncEndOfContents = fn_ASN1BEREncEndOfContents;
    g_EncS32 = fn_ASN1BEREncS32;
    g_EncOctetString = fn_ASN1BEREncOctetString;
    g_EncUTF8String = fn_ASN1BEREncUTF8String;
    g_EncOid2 = fn_ASN1BEREncObjectIdentifier2;
    g_DecExplicitTag = fn_ASN1BERDecExplicitTag;
    g_DecEndOfContents = fn_ASN1BERDecEndOfContents;
    g_DecS32 = fn_ASN1BERDecS32Val;
    g_DecOctetString = fn_ASN1BERDecOctetString;
    g_DecUTF8String = fn_ASN1BERDecUTF8String;
    g_DecOid2 = fn_ASN1BERDecObjectIdentifier2;
    g_OctetFree = fn_ASN1octetstring_free;
    g_Utf8Free = fn_ASN1utf8string_free;

    /* 1. Module / Encoder / Decoder / World lifecycle */
    const ASN1GenericFun_t encfns[] = { (ASN1GenericFun_t)enc_test_pdu };
    const ASN1GenericFun_t decfns[] = { (ASN1GenericFun_t)dec_test_pdu };
    const ASN1FreeFun_t freefns[]   = { free_test_pdu };
    const ASN1uint32_t sizes[]      = { sizeof(TestPdu) };

    CHECK(fn_ASN1_CreateModule(ASN1_THIS_VERSION, ASN1_BER_RULE_DER, 0, 1, NULL, decfns, freefns, sizes, 0) == NULL, "CreateModule NULL enc");
    ASN1module_t mod = fn_ASN1_CreateModule(ASN1_THIS_VERSION, ASN1_BER_RULE_DER, ASN1FLAGS_NOASSERT, 1, encfns, decfns, freefns, sizes, 0x61736E31u);
    CHECK(mod != NULL && mod->eRule == ASN1_BER_RULE_DER && mod->cPDUs == 1, "CreateModule");

    ASN1octet_t smallbuf[4] = { 1, 2, 3, 4 };
    ASN1octet_t bs_in_dummy[4] = { 0 };
    ASN1encoding_t enc = NULL;
    CHECK(fn_ASN1_CreateEncoder(mod, &enc, smallbuf, 0, NULL) == ASN1_SUCCESS, "CreateEncoder 0 size");
    CHECK(enc && enc->magic == 0x44434E45u && enc->buf == NULL && !(enc->dwFlags & ASN1ENCODE_SETBUFFER), "CreateEncoder 0-size semantics");
    fn_ASN1_CloseEncoder(enc);

    ASN1decoding_t dec = NULL;
    CHECK(fn_ASN1_CreateDecoder(mod, &dec, smallbuf, 0, NULL) == ASN1_SUCCESS, "CreateDecoder 0 size");
    CHECK(dec && dec->magic == 0x44434544u && dec->buf == smallbuf && (dec->dwFlags & ASN1DECODE_SETBUFFER), "CreateDecoder 0-size semantics");
    fn_ASN1_CloseDecoder(dec);

    void *world = NULL;
    CHECK(fn_ASN1_CreateWorld(mod, &world) == ASN1_SUCCESS && world != NULL, "CreateWorld");
    fn_ASN1_CloseWorld(world);

    /* 2. Full BER/DER primitive round-trip */
    CHECK(fn_ASN1_CreateEncoder(mod, &enc, NULL, 0, NULL) == ASN1_SUCCESS, "CreateEncoder dynamic");
    ASN1optionparam_t opt = { ASN1OPT_GET_RULE };
    CHECK(fn_ASN1_GetEncoderOption(enc, &opt) == ASN1_SUCCESS && opt.eRule == ASN1_BER_RULE_DER, "GetEncoderOption rule");
    ASN1optionparam_t bad_rule = { ASN1OPT_CHANGE_RULE };
    bad_rule.eRule = ASN1_PER_RULE_ALIGNED;
    CHECK(fn_ASN1_SetEncoderOption(enc, &bad_rule) == ASN1_ERR_RULE, "Reject BER->PER rule switch");
    ASN1uint32_t huge_bits = 0xFFFFFFFCu;
    CHECK(!fn_ASN1BEREncRemoveZeroBits(&huge_bits, bs_in_dummy) && !fn_ASN1BEREncBitString(enc, 0x03u, 0xFFFFFFFCu, bs_in_dummy), "Reject 32-bit bitlen wrap");
    fn_ASN1EncSetError(enc, ASN1_SUCCESS);

    ASN1uint32_t seq_off = 0;
    CHECK(fn_ASN1BEREncExplicitTag(enc, 0x10u, &seq_off), "EncExplicitTag SEQ");
    CHECK(fn_ASN1BEREncBool(enc, 0x01u, 1), "EncBool TRUE");
    CHECK(fn_ASN1BEREncBool(enc, 0x01u, 0), "EncBool FALSE");
    CHECK(fn_ASN1BEREncS32(enc, 0x02u, -128), "EncS32 -128");
    CHECK(fn_ASN1BEREncS32(enc, 0x02u, -32768), "EncS32 -32768");
    CHECK(fn_ASN1BEREncS32(enc, 0x02u, -123456789), "EncS32 -123456789");
    CHECK(fn_ASN1BEREncU32(enc, 0x02u, 255u), "EncU32 255");
    CHECK(fn_ASN1BEREncU32(enc, 0x02u, 65535u), "EncU32 65535");
    CHECK(fn_ASN1BEREncU32(enc, 0x02u, 0xFFFFFFFFu), "EncU32 UINT32_MAX");

    ASN1octet_t sx_bytes[6] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB };
    ASN1intx_t sx_in = { 6, sx_bytes };
    CHECK(fn_ASN1BEREncSX(enc, 0x02u, &sx_in), "EncSX");

    CHECK(fn_ASN1BEREncDouble(enc, 0x09u, 0.0), "EncDouble 0");
    CHECK(fn_ASN1BEREncDouble(enc, 0x09u, -42.625), "EncDouble -42.625");
    CHECK(fn_ASN1BEREncDouble(enc, 0x09u, INFINITY), "EncDouble +Inf");
    CHECK(fn_ASN1BEREncNull(enc, 0x05u), "EncNull");

    ASN1octet_t bs_in[2] = { 0xAA, 0xF8 }; /* 13 bits: 10101010 11111 */
    ASN1uint32_t trim_bits = 16;
    ASN1octet_t trim_buf[2] = { 0xAA, 0xF0 };
    CHECK(fn_ASN1BEREncRemoveZeroBits(&trim_bits, trim_buf) && trim_bits == 12, "RemoveZeroBits (%lu)", (unsigned long)trim_bits);
    CHECK(fn_ASN1BEREncBitString(enc, 0x03u, 13, bs_in), "EncBitString");

    ASN1octet_t os_in[200];
    for (int i = 0; i < 200; i++) os_in[i] = (ASN1octet_t)(i ^ 0x5A);
    CHECK(fn_ASN1BEREncOctetString(enc, 0x04u, 200, os_in), "EncOctetString 200 bytes (long len)");

    char cs_in[] = "HelloASN1";
    CHECK(fn_ASN1BEREncCharString(enc, 0x13u, 9, cs_in), "EncCharString");
    ASN1char16_t c16_in[3] = { 0x0041, 0x03B1, 0x4E2D };
    CHECK(fn_ASN1BEREncChar16String(enc, 0x1Eu, 3, c16_in), "EncChar16String");
    ASN1char32_t c32_in[2] = { 0x00000041u, 0x0001F600u };
    CHECK(fn_ASN1BEREncChar32String(enc, 0x1Cu, 2, c32_in), "EncChar32String");
    CHECK(fn_ASN1BEREncZeroMultibyteString(enc, 0x16u, (ASN1ztcharstring_t)"ia5@example.com"), "EncZeroMultibyteString");

    /* UTF8String with ASCII + Greek + CJK + surrogate-pair emoji U+1F680 */
    WCHAR utf16_in[] = { L'A', 0x03A9, 0x6F22, 0xD83D, 0xDE80 };
    CHECK(fn_ASN1BEREncUTF8String(enc, 0x0Cu, 5, utf16_in), "EncUTF8String");

    ASN1objectidentifier2_t oid2_in = { 7, { 1, 2, 840, 113549, 1, 7, 2 } };
    CHECK(fn_ASN1BEREncObjectIdentifier2(enc, 0x06u, &oid2_in), "EncOid2");

    ASN1encodedOID_t eoid_in = { 0, NULL };
    CHECK(fn_ASN1BERDotVal2Eoid(enc, (char *)"2.999.42.1", &eoid_in) && eoid_in.length > 0, "DotVal2Eoid");
    CHECK(fn_ASN1BEREncEoid(enc, 0x06u, &eoid_in), "EncEoid");

    ASN1generalizedtime_t gt_in = { 2026, 12, 6, 15, 30, 45, 250, 0, 120 }; /* +02:00 -> 13:30:45.25Z in DER */
    CHECK(fn_ASN1BEREncGeneralizedTime(enc, 0x18u, &gt_in), "EncGeneralizedTime");
    ASN1utctime_t ut_in = { 26, 12, 6, 13, 30, 45, 1, 0 };
    CHECK(fn_ASN1BEREncUTCTime(enc, 0x17u, &ut_in), "EncUTCTime");

    /* Explicit context tag [3] EXPLICIT containing INTEGER 77 */
    ASN1uint32_t ctx_off = 0;
    CHECK(fn_ASN1BEREncExplicitTag(enc, 0x80000003u, &ctx_off), "EncExplicitTag [3]");
    CHECK(fn_ASN1BEREncS32(enc, 0x02u, 77), "EncS32 77 inside [3]");
    CHECK(fn_ASN1BEREncEndOfContents(enc, ctx_off), "EndOfContents [3]");

    /* DER SET OF canonical block sorting: encode 0x02 01 05, 0x02 01 01, 0x02 01 03 -> must sort to 1, 3, 5 */
    ASN1uint32_t set_off = 0;
    CHECK(fn_ASN1BEREncExplicitTag(enc, 0x11u, &set_off), "EncExplicitTag SET");
    void *blk = NULL;
    CHECK(fn_ASN1CEREncBeginBlk(enc, ASN1_DER_SET_OF_BLOCK, &blk) && blk, "CEREncBeginBlk");
    ASN1int32_t set_vals[3] = { 5, 1, 3 };
    for (int i = 0; i < 3; i++) {
        ASN1encoding_t sub = NULL;
        CHECK(fn_ASN1CEREncNewBlkElement(blk, &sub) && sub, "CEREncNewBlkElement");
        CHECK(fn_ASN1BEREncS32(sub, 0x02u, set_vals[i]), "EncS32 in SET");
        CHECK(fn_ASN1CEREncFlushBlkElement(blk), "CEREncFlushBlkElement");
    }
    CHECK(fn_ASN1CEREncEndBlk(blk), "CEREncEndBlk");
    CHECK(fn_ASN1BEREncEndOfContents(enc, set_off), "EndOfContents SET");

    /* OpenType: raw encoded NULL (05 00) */
    ASN1octet_t raw_null[2] = { 0x05, 0x00 };
    ASN1open_t open_in = { 2, { raw_null } };
    CHECK(fn_ASN1BEREncOpenType(enc, &open_in), "EncOpenType");

    CHECK(fn_ASN1BEREncEndOfContents(enc, seq_off), "EndOfContents SEQ (relocating >128 bytes)");
    CHECK(fn_ASN1BEREncFlush(enc) && enc->len > 250, "EncFlush len=%lu", (unsigned long)enc->len);

    /* Now decode everything back and verify exact equality */
    CHECK(fn_ASN1_CreateDecoder(mod, &dec, enc->buf, enc->len, NULL) == ASN1_SUCCESS, "CreateDecoder");
    ASN1uint32_t peek = 0;
    CHECK(fn_ASN1BERDecPeekTag(dec, &peek) && peek == 0x10u, "PeekTag SEQ got %#lx", (unsigned long)peek);

    ASN1decoding_t dd = NULL;
    ASN1octet_t *di = NULL;
    CHECK(fn_ASN1BERDecExplicitTag(dec, 0x10u, &dd, &di) && dd && di, "DecExplicitTag SEQ");
    CHECK(fn_ASN1BERDecNotEndOfContents(dd, di) == 1, "NotEndOfContents start");

    ASN1bool_t b1 = 0, b2 = 1;
    CHECK(fn_ASN1BERDecBool(dd, 0x01u, &b1) && b1 == 1, "DecBool TRUE");
    CHECK(fn_ASN1BERDecBool(dd, 0x01u, &b2) && b2 == 0, "DecBool FALSE");

    ASN1int8_t s8 = 0; ASN1int16_t s16 = 0; ASN1int32_t s32 = 0;
    ASN1uint8_t u8 = 0; ASN1uint16_t u16 = 0; ASN1uint32_t u32 = 0;
    CHECK(fn_ASN1BERDecS8Val(dd, 0x02u, &s8) && s8 == -128, "DecS8Val %d", s8);
    CHECK(fn_ASN1BERDecS16Val(dd, 0x02u, &s16) && s16 == -32768, "DecS16Val %d", s16);
    CHECK(fn_ASN1BERDecS32Val(dd, 0x02u, &s32) && s32 == -123456789, "DecS32Val %ld", (long)s32);
    CHECK(fn_ASN1BERDecU8Val(dd, 0x02u, &u8) && u8 == 255u, "DecU8Val %u", u8);
    CHECK(fn_ASN1BERDecU16Val(dd, 0x02u, &u16) && u16 == 65535u, "DecU16Val %u", u16);
    CHECK(fn_ASN1BERDecU32Val(dd, 0x02u, &u32) && u32 == 0xFFFFFFFFu, "DecU32Val %#lx", (unsigned long)u32);

    ASN1intx_t sx_out = { 0, NULL };
    CHECK(fn_ASN1BERDecSXVal(dd, 0x02u, &sx_out) && fn_ASN1intx_cmp(&sx_in, &sx_out) == 0, "DecSXVal");
    CHECK(fn_ASN1intx2uint64(&sx_out) == 0x0123456789ABULL, "intx2uint64");
    fn_ASN1intx_free(&sx_out);

    double d0 = 1.0, d1 = 0.0, dinf = 0.0;
    CHECK(fn_ASN1BERDecDouble(dd, 0x09u, &d0) && d0 == 0.0, "DecDouble 0");
    CHECK(fn_ASN1BERDecDouble(dd, 0x09u, &d1) && d1 == -42.625, "DecDouble -42.625 got %f", d1);
    CHECK(fn_ASN1BERDecDouble(dd, 0x09u, &dinf) && isinf(dinf) && dinf > 0, "DecDouble +Inf");
    CHECK(fn_ASN1BERDecNull(dd, 0x05u), "DecNull");

    ASN1bitstring_t bs_out = { 0, NULL };
    CHECK(fn_ASN1BERDecBitString(dd, 0x03u, &bs_out) && bs_out.length == 13 && bs_out.value[0] == 0xAA && (bs_out.value[1] & 0xF8) == 0xF8, "DecBitString");
    ASN1bitstring_t bs_ref = { 13, bs_in };
    CHECK(fn_ASN1bitstring_cmp(&bs_ref, &bs_out, 0) == 0, "bitstring_cmp");
    fn_ASN1bitstring_free(&bs_out);

    ASN1octetstring_t os_out = { 0, NULL };
    CHECK(fn_ASN1BERDecOctetString2(dd, 0x04u, &os_out) && os_out.length == 200 && memcmp(os_out.value, os_in, 200) == 0, "DecOctetString2 zero-copy");
    /* Calling free on zero-copy pointer must be safe no-op */
    fn_ASN1octetstring_free(&os_out);

    ASN1charstring_t cs_out = { 0, NULL };
    CHECK(fn_ASN1BERDecCharString(dd, 0x13u, &cs_out) && cs_out.length == 9 && memcmp(cs_out.value, "HelloASN1", 9) == 0, "DecCharString");
    fn_ASN1charstring_free(&cs_out);

    ASN1char16string_t c16_out = { 0, NULL };
    CHECK(fn_ASN1BERDecChar16String(dd, 0x1Eu, &c16_out) && c16_out.length == 3 && c16_out.value[2] == 0x4E2D, "DecChar16String");
    fn_ASN1char16string_free(&c16_out);

    ASN1char32string_t c32_out = { 0, NULL };
    CHECK(fn_ASN1BERDecChar32String(dd, 0x1Cu, &c32_out) && c32_out.length == 2 && c32_out.value[1] == 0x0001F600u, "DecChar32String");
    fn_ASN1char32string_free(&c32_out);

    ASN1ztcharstring_t zmb_out = NULL;
    CHECK(fn_ASN1BERDecZeroMultibyteString(dd, 0x16u, &zmb_out) && zmb_out && strcmp(zmb_out, "ia5@example.com") == 0, "DecZeroMultibyteString");
    CHECK(fn_ASN1ztcharstring_cmp(zmb_out, (ASN1ztcharstring_t)"ia5@example.com") == 0, "ztcharstring_cmp");
    fn_ASN1ztcharstring_free(zmb_out);

    ASN1wstring_t u8_out = { 0, NULL };
    CHECK(fn_ASN1BERDecUTF8String(dd, 0x0Cu, &u8_out) && u8_out.length == 5 && memcmp(u8_out.value, utf16_in, 10) == 0, "DecUTF8String");
    fn_ASN1utf8string_free(&u8_out);

    ASN1objectidentifier2_t oid2_out = { 0 };
    CHECK(fn_ASN1BERDecObjectIdentifier2(dd, 0x06u, &oid2_out) && fn_ASN1objectidentifier2_cmp(&oid2_in, &oid2_out) == 0, "DecOid2");

    ASN1encodedOID_t eoid_out = { 0, NULL };
    char *dot_out = NULL;
    CHECK(fn_ASN1BERDecEoid(dd, 0x06u, &eoid_out) && eoid_out.length == eoid_in.length, "DecEoid");
    CHECK(fn_ASN1BEREoid2DotVal(dd, &eoid_out, &dot_out) && dot_out && strcmp(dot_out, "2.999.42.1") == 0, "Eoid2DotVal (%s)", dot_out ? dot_out : "null");
    fn_ASN1Free(dot_out);
    fn_ASN1BEREoid_free(&eoid_out);
    fn_ASN1BEREoid_free(&eoid_in);

    ASN1generalizedtime_t gt_out = { 0 };
    CHECK(fn_ASN1BERDecGeneralizedTime(dd, 0x18u, &gt_out) && gt_out.universal == 1 && gt_out.hour == 13 && gt_out.millisecond == 250, "DecGeneralizedTime");
    CHECK(fn_ASN1generalizedtime_cmp(&gt_in, &gt_out) == 0, "generalizedtime_cmp across TZ");

    ASN1utctime_t ut_out = { 0 };
    CHECK(fn_ASN1BERDecUTCTime(dd, 0x17u, &ut_out) && fn_ASN1utctime_cmp(&ut_in, &ut_out) == 0, "DecUTCTime");

    ASN1decoding_t dd_ctx = NULL; ASN1octet_t *di_ctx = NULL;
    CHECK(fn_ASN1BERDecExplicitTag(dd, 0x80000003u, &dd_ctx, &di_ctx), "DecExplicitTag [3]");
    ASN1int32_t v77 = 0;
    CHECK(fn_ASN1BERDecS32Val(dd_ctx, 0x02u, &v77) && v77 == 77, "DecS32Val 77");
    CHECK(fn_ASN1BERDecEndOfContents(dd, dd_ctx, di_ctx), "DecEndOfContents [3]");

    /* Verify DER SET OF sorted order: 1, 3, 5 */
    ASN1decoding_t dd_set = NULL; ASN1octet_t *di_set = NULL;
    CHECK(fn_ASN1BERDecExplicitTag(dd, 0x11u, &dd_set, &di_set), "DecExplicitTag SET");
    ASN1int32_t got_set[3] = { 0, 0, 0 };
    for (int i = 0; i < 3; i++) {
        CHECK(fn_ASN1BERDecNotEndOfContents(dd_set, di_set) == 1, "SET NotEndOfContents %d", i);
        CHECK(fn_ASN1BERDecS32Val(dd_set, 0x02u, &got_set[i]), "SET elem %d", i);
    }
    CHECK(got_set[0] == 1 && got_set[1] == 3 && got_set[2] == 5, "DER SET OF sorted (%ld,%ld,%ld)", (long)got_set[0], (long)got_set[1], (long)got_set[2]);
    CHECK(fn_ASN1BERDecNotEndOfContents(dd_set, di_set) == 0, "SET at end");
    CHECK(fn_ASN1BERDecEndOfContents(dd, dd_set, di_set), "DecEndOfContents SET");

    ASN1open_t open_out = { 0, { NULL } };
    CHECK(fn_ASN1BERDecOpenType(dd, &open_out) && fn_ASN1open_cmp(&open_in, &open_out) == 0, "DecOpenType");
    fn_ASN1open_free(&open_out);

    CHECK(fn_ASN1BERDecNotEndOfContents(dd, di) == 0, "NotEndOfContents at end");
    CHECK(fn_ASN1BERDecEndOfContents(dec, dd, di), "DecEndOfContents SEQ");
    CHECK(fn_ASN1BERDecFlush(dec) && dec->len == enc->len, "DecFlush consumed exact length");

    fn_ASN1_CloseDecoder(dec);
    fn_ASN1_CloseEncoder2(enc);

    /* 3. Indefinite-length BER decoding + CER >1000-byte chunking round-trip */
    {
        ASN1octet_t indef[] = { 0x30, 0x80, 0x02, 0x01, 0x2A, 0x05, 0x00, 0x00, 0x00 };
        CHECK(fn_ASN1_CreateDecoder(mod, &dec, indef, sizeof indef, NULL) == ASN1_SUCCESS, "CreateDecoder indef");
        ASN1decoding_t d2 = NULL; ASN1octet_t *di2 = NULL;
        ASN1int32_t v42 = 0;
        CHECK(fn_ASN1BERDecExplicitTag(dec, 0x10u, &d2, &di2) && di2 == NULL, "DecExplicitTag indef");
        CHECK(fn_ASN1BERDecNotEndOfContents(d2, di2) == 1, "indef NotEOC 1");
        CHECK(fn_ASN1BERDecS32Val(d2, 0x02u, &v42) && v42 == 42, "indef S32 42");
        CHECK(fn_ASN1BERDecSkip(d2), "indef Skip NULL");
        CHECK(fn_ASN1BERDecNotEndOfContents(d2, di2) == 0, "indef NotEOC at 00 00");
        CHECK(fn_ASN1BERDecEndOfContents(dec, d2, di2), "indef EndOfContents");
        fn_ASN1_CloseDecoder(dec);

        /* CER chunked octet string > 1000 bytes */
        CHECK(fn_ASN1_CreateEncoder(mod, &enc, NULL, 0, NULL) == ASN1_SUCCESS, "CreateEncoder CER");
        ASN1optionparam_t set_cer = { ASN1OPT_CHANGE_RULE };
        set_cer.eRule = ASN1_BER_RULE_CER;
        CHECK(fn_ASN1_SetEncoderOption(enc, &set_cer) == ASN1_SUCCESS, "SetEncoderOption CER");
        ASN1octet_t big[1500];
        for (int i = 0; i < 1500; i++) big[i] = (ASN1octet_t)(i * 3 + 7);
        CHECK(fn_ASN1CEREncOctetString(enc, 0x04u, 1500, big) && enc->buf[0] == 0x24 && enc->buf[1] == 0x80, "CEREncOctetString chunked");
        CHECK(fn_ASN1_CreateDecoder(mod, &dec, enc->buf, enc->len, NULL) == ASN1_SUCCESS, "CreateDecoder CER");
        ASN1octetstring_t big_out = { 0, NULL };
        CHECK(fn_ASN1BERDecOctetString(dec, 0x04u, &big_out) && big_out.length == 1500 && memcmp(big_out.value, big, 1500) == 0, "Dec constructed CER OctetString");
        fn_ASN1octetstring_free(&big_out);
        fn_ASN1_CloseDecoder(dec);
        fn_ASN1_CloseEncoder2(enc);
    }

    /* 4. ASN1_Encode / ASN1_Decode with guest module callbacks */
    {
        ASN1octet_t payload[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        WCHAR greeting[] = L"Titania";
        TestPdu in_pdu = { 2026, { 4, payload }, { 7, greeting }, { 4, { 1, 3, 6, 1 } } };
        CHECK(fn_ASN1_CreateEncoder(mod, &enc, NULL, 0, NULL) == ASN1_SUCCESS, "CreateEncoder PDU");
        CHECK(fn_ASN1_Encode(enc, &in_pdu, 0, ASN1ENCODE_ALLOCATEBUFFER, NULL, 0) == ASN1_SUCCESS && enc->buf && enc->len > 10, "ASN1_Encode PDU");

        CHECK(fn_ASN1_CreateDecoder(mod, &dec, NULL, 0, NULL) == ASN1_SUCCESS, "CreateDecoder PDU");
        void *out_ptr = NULL;
        CHECK(fn_ASN1_Decode(dec, &out_ptr, 0, ASN1DECODE_SETBUFFER, enc->buf, enc->len) == ASN1_SUCCESS && out_ptr != NULL, "ASN1_Decode PDU");
        TestPdu *out_pdu = (TestPdu *)out_ptr;
        CHECK(out_pdu->num == 2026 && out_pdu->bytes.length == 4 && memcmp(out_pdu->bytes.value, payload, 4) == 0, "Decoded PDU fields");
        CHECK(out_pdu->text.length == 7 && memcmp(out_pdu->text.value, greeting, 14) == 0, "Decoded PDU text");
        CHECK(fn_ASN1objectidentifier2_cmp(&in_pdu.oid, &out_pdu->oid) == 0, "Decoded PDU OID");

        g_free_cb_called = 0;
        fn_ASN1_FreeDecoded(dec, out_ptr, 0);
        CHECK(g_free_cb_called == 1, "ASN1_FreeDecoded invoked guest free callback");
        fn_ASN1_FreeEncoded(enc, enc->buf);
        fn_ASN1_CloseDecoder(dec);
        fn_ASN1_CloseEncoder(enc);
    }

    /* 5. Malformed / truncated / over-nested input rejection */
    {
        /* Truncated length */
        ASN1octet_t bad1[] = { 0x04, 0x82, 0x01 };
        fn_ASN1_CreateDecoder(mod, &dec, bad1, sizeof bad1, NULL);
        ASN1octetstring_t os = { 0, NULL };
        CHECK(!fn_ASN1BERDecOctetString(dec, 0x04u, &os) && dec->err == ASN1_ERR_EOD, "Reject truncated length");
        fn_ASN1_CloseDecoder(dec);

        /* Reserved 0xFF length */
        ASN1octet_t bad2[] = { 0x04, 0xFF, 0x00 };
        fn_ASN1_CreateDecoder(mod, &dec, bad2, sizeof bad2, NULL);
        CHECK(!fn_ASN1BERDecOctetString(dec, 0x04u, &os) && dec->err == ASN1_ERR_CORRUPT, "Reject 0xFF length");
        fn_ASN1_CloseDecoder(dec);

        /* Negative integer into U32 */
        ASN1octet_t bad3[] = { 0x02, 0x01, 0xFF };
        fn_ASN1_CreateDecoder(mod, &dec, bad3, sizeof bad3, NULL);
        ASN1uint32_t uv = 0;
        CHECK(!fn_ASN1BERDecU32Val(dec, 0x02u, &uv), "Reject negative into U32");
        fn_ASN1_CloseDecoder(dec);

        /* Invalid UTF-8 (overlong C0 AF) */
        ASN1octet_t bad4[] = { 0x0C, 0x02, 0xC0, 0xAF };
        fn_ASN1_CreateDecoder(mod, &dec, bad4, sizeof bad4, NULL);
        ASN1wstring_t ws = { 0, NULL };
        CHECK(!fn_ASN1BERDecUTF8String(dec, 0x0Cu, &ws) && dec->err == ASN1_ERR_UTF8, "Reject overlong UTF-8");
        fn_ASN1_CloseDecoder(dec);

        /* Deeply nested indefinite SEQUENCE (>64 depth) */
        ASN1octet_t deep[160];
        for (int i = 0; i < 80; i++) { deep[2 * i] = 0x30; deep[2 * i + 1] = 0x80; }
        fn_ASN1_CreateDecoder(mod, &dec, deep, sizeof deep, NULL);
        CHECK(!fn_ASN1BERDecSkip(dec), "Reject deep nesting (>64)");
        fn_ASN1_CloseDecoder(dec);

        /* H1 regression: indefinite explicit tag inside definite explicit tag must not read past outer bound */
        ASN1octet_t h1_wire[] = { 0x30, 0x05, 0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x7F, 0x00, 0x00 };
        fn_ASN1_CreateDecoder(mod, &dec, h1_wire, sizeof h1_wire, NULL);
        ASN1decoding_t h1_d1 = NULL, h1_d2 = NULL;
        ASN1octet_t *h1_i1 = NULL, *h1_i2 = NULL;
        ASN1int32_t h1_v = 0;
        CHECK(fn_ASN1BERDecExplicitTag(dec, 0x10u, &h1_d1, &h1_i1) && h1_i1 == h1_wire + 7, "H1 outer explicit");
        CHECK(fn_ASN1BERDecExplicitTag(h1_d1, 0x10u, &h1_d2, &h1_i2) && h1_i2 == NULL, "H1 inner indef explicit");
        CHECK(fn_ASN1BERDecS32Val(h1_d2, 0x02u, &h1_v) && h1_v == 1, "H1 inner S32 == 1");
        CHECK(!fn_ASN1BERDecS32Val(h1_d2, 0x02u, &h1_v) && dec->err == ASN1_ERR_EOD, "H1 reject read past outer bound");
        CHECK(!fn_ASN1BERDecEndOfContents(h1_d1, h1_d2, h1_i2) && dec->err == ASN1_ERR_EOD, "H1 reject EOC past outer bound");
        fn_ASN1_CloseDecoder(dec);

        /* H2 regression: ASN1OPT_CHANGE_RULE after ASN1_CloseModule must not UAF */
        ASN1module_t tmp_mod = fn_ASN1_CreateModule(ASN1_THIS_VERSION, ASN1_BER_RULE_DER, 0, 1, encfns, decfns, freefns, sizes, 0x32323232u);
        ASN1encoding_t tmp_enc = NULL; ASN1decoding_t tmp_dec = NULL;
        CHECK(tmp_mod && fn_ASN1_CreateEncoder(tmp_mod, &tmp_enc, NULL, 0, NULL) == ASN1_SUCCESS &&
              fn_ASN1_CreateDecoder(tmp_mod, &tmp_dec, NULL, 0, NULL) == ASN1_SUCCESS, "H2 setup");
        fn_ASN1_CloseModule(tmp_mod);
        ASN1optionparam_t chg = { ASN1OPT_CHANGE_RULE };
        chg.eRule = ASN1_BER_RULE_BER;
        CHECK(fn_ASN1_SetEncoderOption(tmp_enc, &chg) == ASN1_ERR_RULE, "H2 SetEncoderOption closed module");
        CHECK(fn_ASN1_SetDecoderOption(tmp_dec, &chg) == ASN1_ERR_RULE, "H2 SetDecoderOption closed module");
        fn_ASN1_CloseEncoder(tmp_enc);
        fn_ASN1_CloseDecoder(tmp_dec);
    }

    /* 6. ASN1intx_* arithmetic & conversions */
    {
        ASN1intx_t a = { 0, NULL }, b = { 0, NULL }, sum = { 0, NULL }, diff = { 0, NULL }, dup = { 0, NULL };
        fn_ASN1intx_setuint32(&a, 0x80000000u);
        fn_ASN1intx_setuint32(&b, 1000u);
        CHECK(fn_ASN1intxisuint32(&a) == 1 && fn_ASN1intx2uint32(&a) == 0x80000000u, "intx setuint32/2uint32");
        CHECK(fn_ASN1intx_uoctets(&a) == 4 && fn_ASN1uint32_uoctets(0x10000u) == 3 && fn_ASN1int32_octets(-129) == 2, "uoctets/octets");
        fn_ASN1intx_add(&sum, &a, &b);
        CHECK(fn_ASN1intx2uint32(&sum) == 0x800003E8u, "intx_add");
        fn_ASN1intx_sub(&diff, &b, &a);
        CHECK(fn_ASN1intxisuint32(&diff) == 0 && fn_ASN1intx_cmp(&diff, &b) < 0, "intx_sub negative");
        CHECK(fn_ASN1intx_dup(&dup, &sum) && fn_ASN1intx_cmp(&dup, &sum) == 0, "intx_dup");
        fn_ASN1intx_free(&a); fn_ASN1intx_free(&b); fn_ASN1intx_free(&sum); fn_ASN1intx_free(&diff); fn_ASN1intx_free(&dup);
    }

    fn_ASN1_CloseModule(mod);
    FreeLibrary(h);
}

/* ---- mssign32 structures ---- */
#pragma pack(push, 8)
typedef struct { DWORD cbSize; DWORD cbBlob; BYTE *pbBlob; } TT_SIGNER_CONTEXT;
typedef struct { DWORD cbSize; LPCWSTR pwszFileName; HANDLE hFile; } TT_SIGNER_FILE_INFO;
typedef struct { DWORD cbSize; DWORD *pdwIndex; DWORD dwSubjectChoice; union { TT_SIGNER_FILE_INFO *pSignerFileInfo; void *pSignerBlobInfo; }; } TT_SIGNER_SUBJECT_INFO;
typedef struct { DWORD cbSize; PCCERT_CONTEXT pSigningCert; DWORD dwCertPolicy; HCERTSTORE hCertStore; } TT_SIGNER_CERT_STORE_INFO;
typedef struct { DWORD cbSize; DWORD dwCertChoice; union { LPCWSTR pwszSpcFile; TT_SIGNER_CERT_STORE_INFO *pCertStoreInfo; void *pSpcChainInfo; }; HWND hwnd; } TT_SIGNER_CERT;
typedef struct { DWORD cbSize; ALG_ID algidHash; DWORD dwAttrChoice; union { void *pAttrAuthcode; }; PCRYPT_ATTRIBUTES psAuthenticated; PCRYPT_ATTRIBUTES psUnauthenticated; } TT_SIGNER_SIGNATURE_INFO;
typedef struct { DWORD cbSize; LPCWSTR pwszProviderName; DWORD dwProviderType; DWORD dwKeySpec; DWORD dwPvkChoice; union { LPWSTR pwszPvkFileName; LPWSTR pwszKeyContainer; }; } TT_SIGNER_PROVIDER_INFO;
typedef struct { DWORD cbSize; GUID *pGuidSubject; DWORD cbBlob; BYTE *pbBlob; LPCWSTR pwszDisplayName; } TT_SIGNER_BLOB_INFO;
#pragma pack(pop)

static void test_mssign32(void)
{
    HMODULE h = LoadLibraryA("mssign32.dll");
    CHECK(h != NULL, "LoadLibraryA(mssign32.dll)");
    if (!h) return;

    LOAD_FN(h, HRESULT, SignError, (void));
    LOAD_FN(h, BOOL, PvkPrivateKeySaveToMemory, (HCRYPTPROV, DWORD, HWND, LPCWSTR, DWORD, BYTE *, DWORD *));
    LOAD_FN(h, BOOL, PvkPrivateKeySaveToMemoryA, (HCRYPTPROV, DWORD, HWND, LPCSTR, DWORD, BYTE *, DWORD *));
    LOAD_FN(h, BOOL, PvkPrivateKeyLoadFromMemory, (HCRYPTPROV, BYTE *, DWORD, HWND, LPCWSTR, DWORD, DWORD *));
    LOAD_FN(h, BOOL, PvkPrivateKeyLoadFromMemoryA, (HCRYPTPROV, BYTE *, DWORD, HWND, LPCSTR, DWORD, DWORD *));
    LOAD_FN(h, BOOL, PvkPrivateKeySave, (HCRYPTPROV, HANDLE, DWORD, HWND, LPCWSTR, DWORD));
    LOAD_FN(h, BOOL, PvkPrivateKeySaveA, (HCRYPTPROV, HANDLE, DWORD, HWND, LPCSTR, DWORD));
    LOAD_FN(h, BOOL, PvkPrivateKeyLoad, (HCRYPTPROV, HANDLE, HWND, LPCWSTR, DWORD, DWORD *));
    LOAD_FN(h, BOOL, PvkPrivateKeyLoadA, (HCRYPTPROV, HANDLE, HWND, LPCSTR, DWORD, DWORD *));
    LOAD_FN(h, BOOL, PvkPrivateKeyAcquireContext, (LPCWSTR, DWORD, HANDLE, HWND, LPCWSTR, DWORD *, HCRYPTPROV *, LPWSTR *));
    LOAD_FN(h, BOOL, PvkPrivateKeyAcquireContextA, (LPCSTR, DWORD, HANDLE, HWND, LPCSTR, DWORD *, HCRYPTPROV *, LPSTR *));
    LOAD_FN(h, BOOL, PvkPrivateKeyAcquireContextFromMemory, (LPCWSTR, DWORD, BYTE *, DWORD, HWND, LPCWSTR, DWORD *, HCRYPTPROV *, LPWSTR *));
    LOAD_FN(h, BOOL, PvkPrivateKeyAcquireContextFromMemoryA, (LPCSTR, DWORD, BYTE *, DWORD, HWND, LPCSTR, DWORD *, HCRYPTPROV *, LPSTR *));
    LOAD_FN(h, BOOL, PvkPrivateKeyReleaseContext, (HCRYPTPROV, LPCWSTR, DWORD, LPWSTR));
    LOAD_FN(h, BOOL, PvkPrivateKeyReleaseContextA, (HCRYPTPROV, LPCSTR, DWORD, LPSTR));
    LOAD_FN(h, HRESULT, PvkGetCryptProv, (HWND, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD *, LPWSTR *, HCRYPTPROV *));
    LOAD_FN(h, void, PvkFreeCryptProv, (HCRYPTPROV, LPCWSTR, DWORD, LPWSTR));
    LOAD_FN(h, BOOL, GetCryptProvFromCert, (HWND, PCCERT_CONTEXT, HCRYPTPROV *, DWORD *, BOOL *, LPWSTR *, LPWSTR *, DWORD *));
    LOAD_FN(h, void, FreeCryptProvFromCert, (BOOL, HCRYPTPROV, LPWSTR, DWORD, LPWSTR));
    LOAD_FN(h, PCCERT_CONTEXT, SpcGetCertFromKey, (DWORD, HCERTSTORE, HCRYPTPROV, DWORD));
    LOAD_FN(h, HRESULT, SignerSign, (TT_SIGNER_SUBJECT_INFO *, TT_SIGNER_CERT *, TT_SIGNER_SIGNATURE_INFO *, void *, LPCWSTR, PCRYPT_ATTRIBUTES, void *));
    LOAD_FN(h, HRESULT, SignerSignEx, (DWORD, TT_SIGNER_SUBJECT_INFO *, TT_SIGNER_CERT *, TT_SIGNER_SIGNATURE_INFO *, void *, LPCWSTR, PCRYPT_ATTRIBUTES, void *, TT_SIGNER_CONTEXT **));
    LOAD_FN(h, HRESULT, SignerFreeSignerContext, (TT_SIGNER_CONTEXT *));
    LOAD_FN(h, HRESULT, SignerTimeStamp, (TT_SIGNER_SUBJECT_INFO *, LPCWSTR, PCRYPT_ATTRIBUTES, void *));
    LOAD_FN(h, HRESULT, SignerTimeStampEx, (DWORD, TT_SIGNER_SUBJECT_INFO *, LPCWSTR, PCRYPT_ATTRIBUTES, void *, TT_SIGNER_CONTEXT **));
    LOAD_FN(h, HRESULT, SignerCreateTimeStampRequest, (TT_SIGNER_SUBJECT_INFO *, PCRYPT_ATTRIBUTES, void *, BYTE *, DWORD *));
    LOAD_FN(h, HRESULT, SignerAddTimeStampResponse, (TT_SIGNER_SUBJECT_INFO *, BYTE *, DWORD, void *));
    LOAD_FN(h, HRESULT, SignerAddTimeStampResponseEx, (DWORD, TT_SIGNER_SUBJECT_INFO *, BYTE *, DWORD, void *, TT_SIGNER_CONTEXT **));
    if (g_fails) return;

    /* 1. SignError */
    SetLastError(0);
    CHECK(fn_SignError() == E_UNEXPECTED, "SignError(0) -> E_UNEXPECTED");
    SetLastError(ERROR_FILE_NOT_FOUND);
    CHECK(fn_SignError() == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "SignError(FILE_NOT_FOUND)");
    SetLastError(CRYPT_E_NOT_FOUND);
    CHECK(fn_SignError() == (HRESULT)CRYPT_E_NOT_FOUND, "SignError(CRYPT_E_NOT_FOUND)");

    /* 2. Generate RSA key pair in temporary container */
    WCHAR cont1[64], cont2[64];
    swprintf(cont1, 64, L"tt_mssign_k1_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(cont2, 64, L"tt_mssign_k2_%lu", (unsigned long)GetCurrentProcessId());
    HCRYPTPROV hProv1 = 0, hProv2 = 0;
    CryptAcquireContextW(&hProv1, cont1, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CryptAcquireContextW(&hProv2, cont2, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&hProv1, cont1, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET), "CryptAcquireContextW 1");
    HCRYPTKEY hKey1 = 0;
    CHECK(CryptGenKey(hProv1, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hKey1), "CryptGenKey 1024");

    /* Export public key blob for signature verification */
    DWORD publen = 0;
    CHECK(CryptExportKey(hKey1, 0, PUBLICKEYBLOB, 0, NULL, &publen) && publen > 0, "Export PUBLICKEYBLOB size");
    BYTE *pubblob = (BYTE *)malloc(publen);
    CHECK(CryptExportKey(hKey1, 0, PUBLICKEYBLOB, 0, pubblob, &publen), "Export PUBLICKEYBLOB");
    CryptDestroyKey(hKey1);

    /* 3. Unencrypted PVK save/load round-trip */
    DWORD pvk_len = 0;
    CHECK(fn_PvkPrivateKeySaveToMemory(hProv1, AT_SIGNATURE, NULL, NULL, 0, NULL, &pvk_len) && pvk_len > 24, "PvkSaveToMemory size");
    BYTE *pvk_plain = (BYTE *)malloc(pvk_len);
    CHECK(fn_PvkPrivateKeySaveToMemory(hProv1, AT_SIGNATURE, NULL, NULL, 0, pvk_plain, &pvk_len), "PvkSaveToMemory plain");
    CHECK(*(DWORD *)pvk_plain == 0xB0B5F11Eu && *(DWORD *)(pvk_plain + 12) == 0u, "PVK plain magic/enctype");

    CHECK(CryptAcquireContextW(&hProv2, cont2, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET), "CryptAcquireContextW 2");
    DWORD loaded_spec = 0;
    CHECK(fn_PvkPrivateKeyLoadFromMemory(hProv2, pvk_plain, pvk_len, NULL, NULL, 0, &loaded_spec) && loaded_spec == AT_SIGNATURE, "PvkLoadFromMemory plain");

    /* Sign with loaded key in hProv2 and verify with original public key in hProv1 */
    HCRYPTHASH hHash2 = 0, hHash1 = 0;
    const char *msg = "PVK round-trip check";
    CHECK(CryptCreateHash(hProv2, CALG_SHA_256, 0, 0, &hHash2), "CreateHash 2");
    CHECK(CryptHashData(hHash2, (const BYTE *)msg, (DWORD)strlen(msg), 0), "HashData 2");
    DWORD siglen = 0;
    CHECK(CryptSignHashW(hHash2, AT_SIGNATURE, NULL, 0, NULL, &siglen) && siglen > 0, "SignHash size");
    BYTE *sig = (BYTE *)malloc(siglen);
    CHECK(CryptSignHashW(hHash2, AT_SIGNATURE, NULL, 0, sig, &siglen), "SignHash with loaded PVK");
    CryptDestroyHash(hHash2);

    HCRYPTKEY hPub = 0;
    CHECK(CryptImportKey(hProv1, pubblob, publen, 0, 0, &hPub), "Import PUBLICKEYBLOB");
    CHECK(CryptCreateHash(hProv1, CALG_SHA_256, 0, 0, &hHash1), "CreateHash 1");
    CHECK(CryptHashData(hHash1, (const BYTE *)msg, (DWORD)strlen(msg), 0), "HashData 1");
    CHECK(CryptVerifySignatureW(hHash1, sig, siglen, hPub, NULL, 0), "VerifySignature matches original key!");
    CryptDestroyHash(hHash1);
    CryptDestroyKey(hPub);
    free(sig);

    /* 4. Encrypted RC4/SHA1-PBKDF1 PVK round-trip */
    DWORD enc_len = 0;
    CHECK(fn_PvkPrivateKeySaveToMemory(hProv1, AT_SIGNATURE, NULL, L"TitaniaPVK!424", 1, NULL, &enc_len) && enc_len == pvk_len + 16, "PvkSaveToMemory enc size");
    BYTE *pvk_enc = (BYTE *)malloc(enc_len);
    CHECK(fn_PvkPrivateKeySaveToMemory(hProv1, AT_SIGNATURE, NULL, L"TitaniaPVK!424", 1, pvk_enc, &enc_len), "PvkSaveToMemory enc");
    CHECK(*(DWORD *)pvk_enc == 0xB0B5F11Eu && *(DWORD *)(pvk_enc + 12) == 1u && *(DWORD *)(pvk_enc + 16) == 16u, "PVK enc header");
    CHECK(memcmp(pvk_enc + 24 + 16 + 8, pvk_plain + 24 + 8, pvk_len - 32) != 0, "PVK body actually encrypted");

    /* Wrong password must fail */
    SetLastError(0);
    CHECK(!fn_PvkPrivateKeyLoadFromMemory(hProv2, pvk_enc, enc_len, NULL, L"WrongPassword", 0, &loaded_spec) && GetLastError() == ERROR_INVALID_PASSWORD, "PvkLoad wrong pw fails");

    /* Right password via AcquireContextFromMemory / ReleaseContext */
    HCRYPTPROV hProvMem = 0;
    LPWSTR tmp_cont = NULL;
    DWORD mem_spec = 0;
    CHECK(fn_PvkPrivateKeyAcquireContextFromMemory(NULL, PROV_RSA_AES, pvk_enc, enc_len, NULL, L"TitaniaPVK!424", &mem_spec, &hProvMem, &tmp_cont), "PvkAcquireContextFromMemory enc");
    CHECK(hProvMem != 0 && tmp_cont != NULL && mem_spec == AT_SIGNATURE, "PvkAcquireContextFromMemory outputs");
    CHECK(fn_PvkPrivateKeyReleaseContext(hProvMem, NULL, PROV_RSA_AES, tmp_cont), "PvkReleaseContext");

    /* ANSI AcquireContextFromMemoryA / ReleaseContextA */
    LPSTR tmp_cont_a = NULL;
    CHECK(fn_PvkPrivateKeyAcquireContextFromMemoryA(NULL, PROV_RSA_AES, pvk_enc, enc_len, NULL, "TitaniaPVK!424", &mem_spec, &hProvMem, &tmp_cont_a), "PvkAcquireContextFromMemoryA");
    CHECK(hProvMem != 0 && tmp_cont_a != NULL, "PvkAcquireContextFromMemoryA outputs");
    CHECK(fn_PvkPrivateKeyReleaseContextA(hProvMem, NULL, PROV_RSA_AES, tmp_cont_a), "PvkReleaseContextA");

    /* Bad/truncated PVK rejection */
    BYTE bad_pvk[24] = { 0 };
    CHECK(!fn_PvkPrivateKeyLoadFromMemory(hProv2, bad_pvk, sizeof bad_pvk, NULL, NULL, 0, NULL), "Reject bad PVK magic");

    /* 5. Self-signed certificate -> GetCryptProvFromCert / FreeCryptProvFromCert / SpcGetCertFromKey / SignerSignEx */
    CERT_NAME_BLOB subj = { 0, NULL };
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Titania Signer Test", CERT_X500_NAME_STR, NULL, NULL, &subj.cbData, NULL), "CertStrToName size");
    subj.pbData = (BYTE *)malloc(subj.cbData);
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Titania Signer Test", CERT_X500_NAME_STR, NULL, subj.pbData, &subj.cbData, NULL), "CertStrToName");

    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof kpi);
    kpi.pwszContainerName = cont1;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_SIGNATURE;

    CRYPT_ALGORITHM_IDENTIFIER sigalg;
    memset(&sigalg, 0, sizeof sigalg);
    sigalg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    PCCERT_CONTEXT pCert = CertCreateSelfSignCertificate(hProv1, &subj, 0, &kpi, &sigalg, NULL, NULL, NULL);
    CHECK(pCert != NULL, "CertCreateSelfSignCertificate");

    if (pCert) {
        HCRYPTPROV hCertProv = 0;
        DWORD certSpec = 0, certProvType = 0;
        BOOL didAcq = FALSE;
        LPWSTR tmpC = NULL, provName = NULL;
        CHECK(fn_GetCryptProvFromCert(NULL, pCert, &hCertProv, &certSpec, &didAcq, &tmpC, &provName, &certProvType), "GetCryptProvFromCert");
        CHECK(hCertProv != 0 && certSpec == AT_SIGNATURE, "GetCryptProvFromCert outputs");
        fn_FreeCryptProvFromCert(didAcq, hCertProv, provName, certProvType, tmpC);

        HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(hStore != NULL && CertAddCertificateContextToStore(hStore, pCert, CERT_STORE_ADD_ALWAYS, NULL), "Add cert to store");
        PCCERT_CONTEXT matched = fn_SpcGetCertFromKey(X509_ASN_ENCODING, hStore, hProv1, AT_SIGNATURE);
        CHECK(matched != NULL && matched->cbCertEncoded == pCert->cbCertEncoded, "SpcGetCertFromKey matched");
        if (matched) CertFreeCertificateContext(matched);

        /* Copy our own PE executable to a temp file and Authenticode-sign it via SignerSignEx */
        WCHAR self_path[MAX_PATH] = { 0 }, tmp_dir[MAX_PATH] = { 0 }, signed_pe[MAX_PATH] = { 0 };
        GetModuleFileNameW(NULL, self_path, MAX_PATH);
        GetTempPathW(MAX_PATH, tmp_dir);
        swprintf(signed_pe, MAX_PATH, L"%stt_signed_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
        CHECK(CopyFileW(self_path, signed_pe, FALSE), "CopyFileW PE for signing");

        TT_SIGNER_FILE_INFO fi = { sizeof fi, signed_pe, NULL };
        DWORD sig_idx = 0xFFFFFFFFu;
        TT_SIGNER_SUBJECT_INFO si = { sizeof si, &sig_idx, 1 /* SIGNER_SUBJECT_FILE */, { &fi } };
        TT_SIGNER_CERT_STORE_INFO csi = { sizeof csi, pCert, 1 /* SIGNER_CERT_POLICY_STORE */, hStore };
        TT_SIGNER_CERT sc = { sizeof sc, 2 /* SIGNER_CERT_STORE */, { NULL }, NULL };
        sc.pCertStoreInfo = &csi;
        TT_SIGNER_SIGNATURE_INFO sgi = { sizeof sgi, CALG_SHA_256, 0, { NULL }, NULL, NULL };
        TT_SIGNER_CONTEXT *sctx = NULL;

        HRESULT hr = fn_SignerSignEx(0, &si, &sc, &sgi, NULL, NULL, NULL, NULL, &sctx);
        CHECK(hr == S_OK && sctx != NULL && sctx->cbBlob > 64 && sctx->pbBlob != NULL, "SignerSignEx hr=%#lx", (unsigned long)hr);

        /* Verify embedded PKCS#7 signature via CryptQueryObject */
        DWORD enc_type = 0, content_type = 0, fmt_type = 0;
        HCERTSTORE qstore = NULL; HCRYPTMSG qmsg = NULL;
        CHECK(CryptQueryObject(CERT_QUERY_OBJECT_FILE, signed_pe, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                               CERT_QUERY_FORMAT_FLAG_BINARY, 0, &enc_type, &content_type, &fmt_type, &qstore, &qmsg, NULL),
              "CryptQueryObject embedded PKCS#7");
        if (qmsg) {
            DWORD scnt = 0, scl = sizeof scnt;
            CHECK(CryptMsgGetParam(qmsg, CMSG_SIGNER_COUNT_PARAM, 0, &scnt, &scl) && scnt == 1, "Signed PE signer count=%lu", (unsigned long)scnt);
            DWORD attr_len = 0;
            CHECK(CryptMsgGetParam(qmsg, CMSG_SIGNER_AUTH_ATTR_PARAM, 0, NULL, &attr_len) && attr_len > sizeof(CRYPT_ATTRIBUTES), "Signed PE has authenticatedAttributes (%lu)", (unsigned long)attr_len);
            CryptMsgClose(qmsg);
        }
        if (qstore) CertCloseStore(qstore, 0);

        /* Create timestamp request from the signed PE */
        DWORD ts_len = 0;
        CHECK(fn_SignerCreateTimeStampRequest(&si, NULL, NULL, NULL, &ts_len) == S_OK && ts_len > 32, "SignerCreateTimeStampRequest size=%lu", (unsigned long)ts_len);
        BYTE *ts_buf = (BYTE *)malloc(ts_len);
        CHECK(fn_SignerCreateTimeStampRequest(&si, NULL, NULL, ts_buf, &ts_len) == S_OK && ts_buf[0] == 0x30, "SignerCreateTimeStampRequest DER");
        free(ts_buf);

        CHECK(fn_SignerFreeSignerContext(sctx) == S_OK, "SignerFreeSignerContext");
        CHECK(fn_SignerSignEx(0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == E_INVALIDARG, "SignerSignEx NULL args");

        /* H3 regression: crafted CERT_CONTEXT with unmapped SubjectPublicKeyInfo.Algorithm pointers + pProviderInfo */
        {
            CERT_INFO bad_ci = *pCert->pCertInfo;
            bad_ci.SubjectPublicKeyInfo.Algorithm.pszObjId = (LPSTR)(ULONG_PTR)0x1000;
            CERT_CONTEXT bad_cert = *pCert;
            bad_cert.pCertInfo = &bad_ci;

            TT_SIGNER_BLOB_INFO bi = { sizeof bi, NULL, 0, NULL, L"zero-blob" };
            TT_SIGNER_SUBJECT_INFO bsi = { sizeof bsi, NULL, 2 /* SIGNER_SUBJECT_BLOB */, { NULL } };
            bsi.pSignerBlobInfo = &bi;
            TT_SIGNER_CERT_STORE_INFO bcsi = { sizeof bcsi, &bad_cert, 0, NULL };
            TT_SIGNER_CERT bsc = { sizeof bsc, 2 /* SIGNER_CERT_STORE */, { NULL }, NULL };
            bsc.pCertStoreInfo = &bcsi;
            TT_SIGNER_PROVIDER_INFO bpi = { sizeof bpi, NULL, PROV_RSA_AES, AT_SIGNATURE, 2 /* PVK_TYPE_KEYCONTAINER */, { NULL } };
            bpi.pwszKeyContainer = cont1;
            CHECK(fn_SignerSignEx(0, &bsi, &bsc, &sgi, &bpi, NULL, NULL, NULL, NULL) != S_OK, "H3 reject unmapped SPKI pszObjId");

            bad_ci.SubjectPublicKeyInfo.Algorithm.pszObjId = pCert->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId;
            bad_ci.SubjectPublicKeyInfo.Algorithm.Parameters.cbData = 4;
            bad_ci.SubjectPublicKeyInfo.Algorithm.Parameters.pbData = (BYTE *)(ULONG_PTR)0x1000;
            CHECK(fn_SignerSignEx(0, &bsi, &bsc, &sgi, &bpi, NULL, NULL, NULL, NULL) != S_OK, "H3 reject unmapped SPKI Parameters");
        }

        DeleteFileW(signed_pe);
        CertCloseStore(hStore, 0);
        CertFreeCertificateContext(pCert);
    }

    free(subj.pbData);
    free(pvk_enc);
    free(pvk_plain);
    free(pubblob);
    CryptReleaseContext(hProv2, 0);
    CryptReleaseContext(hProv1, 0);
    CryptAcquireContextW(&hProv1, cont1, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CryptAcquireContextW(&hProv2, cont2, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    FreeLibrary(h);
}

int main(void)
{
    test_msasn1();
    test_mssign32();
    if (g_fails) {
        printf("MSASN1/MSSIGN32 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("MSASN1 MSSIGN32 OK\n");
    return 0;
}
