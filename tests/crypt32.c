/* crypt32: ASN.1 encoding/decoding (vectors from Wine's encode tests, which pass on Windows),
 * certificate/CRL/CTL contexts, store providers (memory, collection, registry, file, serialized,
 * PKCS#7, system), properties, serialization, finding, names, chains and policies over a test PKI
 * (tests/crypt32_fixtures.h, made by tests/crypt32_fixtures.sh), CRL revocation. Every function
 * gets its success and failure cases; misuse (NULL arguments, small buffers, bad handles, unknown
 * types/flags, use after delete) checks Windows' result and error code. */
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#define CRYPT_OID_INFO_HAS_EXTRA_FIELDS
#define CERT_CHAIN_FIND_BY_ISSUER_PARA_HAS_EXTRA_FIELDS
#define CMSG_SIGNER_ENCODE_INFO_HAS_CMS_FIELDS
#define CMSG_SIGNED_ENCODE_INFO_HAS_CMS_FIELDS
#define CMSG_ENVELOPED_ENCODE_INFO_HAS_CMS_FIELDS
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <mscat.h>
#include <wchar.h>
#include <stdlib.h>
#ifndef CERT_CERT_PROP_ID
#define CERT_CERT_PROP_ID 32
#endif
#define SECURITY_FLAG_IGNORE_CERT_CN_INVALID 0x1000
#define SECURITY_FLAG_IGNORE_REVOCATION 0x80
#include "crypt32_fixtures.h"
#include "crypt32_trust_fixtures.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
/* a call that must fail with this last error */
#define CHECKERR(call, err) do { SetLastError(0xdeadbeef); BOOL ok_ = (call) != 0; DWORD e_ = GetLastError(); checks++; \
    if (ok_ || e_ != (DWORD)(err)) { printf("FAIL line %d: %s -> %d, error %08lx (want %08lx)\n", __LINE__, #call, ok_, e_, (DWORD)(err)); fails++; } } while (0)
static int memeq(const void *a, const void *b, size_t n) { return !memcmp(a, b, n); }
/* the length of the DER element at p (definite lengths), its header size in *hl */
static DWORD der_len(const BYTE *p, DWORD *hl)
{
    if (p[1] < 0x80) { *hl = 2; return p[1]; }
    DWORD n = p[1] & 0x7f, l = 0;
    for (DWORD i = 0; i < n; i++) l = l << 8 | p[2 + i];
    *hl = 2 + n;
    return l;
}

/* ================================================================== ASN.1 */
static const BYTE bin1[] = { 0x02, 0x01, 0x01 }, bin3[] = { 0x02, 0x02, 0x00, 0x80 }, bin5[] = { 0x02, 0x01, 0x80 },
                  bin6[] = { 0x02, 0x02, 0xff, 0x7f }, bin7[] = { 0x02, 0x04, 0xba, 0xdd, 0xf0, 0x0d };
static const struct { int v; const BYTE *enc; } ints[] = { { 1, bin1 }, { 128, bin3 }, { -128, bin5 }, { -129, bin6 }, { (int)0xbaddf00d, bin7 } };
static void test_integers(void)
{
    BYTE buf[64]; DWORD n;
    for (unsigned i = 0; i < sizeof ints / sizeof ints[0]; i++) {
        n = sizeof buf;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &ints[i].v, 0, NULL, buf, &n) && n == (DWORD)ints[i].enc[1] + 2 && memeq(buf, ints[i].enc, n));
        int back = 0; DWORD bl = sizeof back;
        CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, ints[i].enc, ints[i].enc[1] + 2, 0, NULL, &back, &bl) && back == ints[i].v && bl == sizeof(int));
        /* X509_MULTI_BYTE_INTEGER of the same little-endian bytes encodes the same */
        CRYPT_INTEGER_BLOB b = { sizeof(int), (BYTE *)&ints[i].v };
        n = sizeof buf;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_MULTI_BYTE_INTEGER, &b, 0, NULL, buf, &n) && n == (DWORD)ints[i].enc[1] + 2 && memeq(buf, ints[i].enc, n));
    }
    /* big integers drop redundant sign bytes; X509_MULTI_BYTE_UINT adds a leading zero */
    static const BYTE big[] = { 0xff, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 }, big_enc[] = { 0x02, 0x0a, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0xff, 0xff };
    static const BYTE u[] = { 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0xff, 0xff, 0xff }, u_enc[] = { 0x02, 0x0c, 0x00, 0xff, 0xff, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    CRYPT_INTEGER_BLOB bb = { sizeof big, (BYTE *)big }, ub = { sizeof u, (BYTE *)u };
    n = sizeof buf; CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_MULTI_BYTE_INTEGER, &bb, 0, NULL, buf, &n) && n == sizeof big_enc && memeq(buf, big_enc, n));
    n = sizeof buf; CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_MULTI_BYTE_UINT, &ub, 0, NULL, buf, &n) && n == sizeof u_enc && memeq(buf, u_enc, n));
    /* decoding a multi-byte uint strips the zero again */
    BYTE dec[64]; DWORD dl = sizeof dec;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_MULTI_BYTE_UINT, u_enc, sizeof u_enc, 0, NULL, dec, &dl) && ((CRYPT_INTEGER_BLOB *)dec)->cbData == sizeof u && memeq(((CRYPT_INTEGER_BLOB *)dec)->pbData, u, sizeof u));
    /* CRYPT_ENCODE_ALLOC_FLAG: LocalAlloc'd output */
    BYTE *p = NULL; n = 0;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &ints[4].v, CRYPT_ENCODE_ALLOC_FLAG, NULL, &p, &n) && p && n == 6 && memeq(p, bin7, 6));
    LocalFree(p);
    /* misuse */
    n = sizeof buf;
    CHECKERR(CryptEncodeObjectEx(0, X509_INTEGER, &ints[0].v, 0, NULL, buf, &n), ERROR_FILE_NOT_FOUND);      /* bogus encoding */
    CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, NULL, 0, NULL, buf, &n), STATUS_ACCESS_VIOLATION);   /* no structure */
    CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &ints[0].v, 0, NULL, NULL, NULL), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &ints[0].v, CRYPT_ENCODE_ALLOC_FLAG, NULL, NULL, &n), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, "1.2.3.4.5.6.7.unknown", &ints[0].v, 0, NULL, buf, &n), ERROR_FILE_NOT_FOUND);
    n = 2;   /* too small: the size comes back */
    CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &ints[4].v, 0, NULL, buf, &n), ERROR_MORE_DATA);
    CHECK(n == 6);
    n = 0;   /* size query */
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &ints[4].v, 0, NULL, NULL, &n) && n == 6);
    CHECKERR(CryptEncodeObject(X509_ASN_ENCODING, X509_INTEGER, &ints[0].v, buf, NULL), ERROR_INVALID_PARAMETER);
    dl = sizeof dec;
    CHECKERR(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, bin7, 0, 0, NULL, dec, &dl), CRYPT_E_ASN1_EOD);           /* no data */
    CHECKERR(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, bin7, 3, 0, NULL, dec, &dl), CRYPT_E_ASN1_EOD);           /* truncated */
    CHECKERR(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, (const BYTE *)"\x04\x01\x01", 3, 0, NULL, dec, &dl), CRYPT_E_ASN1_BADTAG);
    CHECKERR(CryptDecodeObjectEx(0, X509_INTEGER, bin7, 6, 0, NULL, dec, &dl), ERROR_FILE_NOT_FOUND);
    CHECKERR(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, bin7, 6, 0, NULL, NULL, NULL), ERROR_INVALID_PARAMETER);
    dl = 1;
    CHECKERR(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, bin7, 6, 0, NULL, dec, &dl), ERROR_MORE_DATA);
    CHECK(dl == sizeof(int));
    /* a 5-byte INTEGER does not fit an int */
    static const BYTE big5[] = { 0x02, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05 };
    dl = sizeof dec;
    CHECKERR(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, big5, sizeof big5, 0, NULL, dec, &dl), CRYPT_E_ASN1_LARGE);
    /* BER indefinite lengths decode; nested without end they fail instead of recursing forever */
    static const BYTE indef[] = { 0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00 };
    CRYPT_SEQUENCE_OF_ANY *sq = NULL;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_SEQUENCE_OF_ANY, indef, sizeof indef, CRYPT_DECODE_ALLOC_FLAG, NULL, &sq, &dl) && sq && sq->cValue == 1);
    LocalFree(sq);
    static BYTE deep[200000];
    for (unsigned i = 0; i < sizeof deep; i += 2) { deep[i] = 0x30; deep[i + 1] = 0x80; }
    dl = sizeof dec;
    CHECKERR(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_SEQUENCE_OF_ANY, deep, sizeof deep, 0, NULL, dec, &dl), CRYPT_E_ASN1_CORRUPT);
    /* CryptDecodeObject (no Ex): same decoders, no allocation flag */
    dl = sizeof dec;
    CHECK(CryptDecodeObject(X509_ASN_ENCODING, X509_INTEGER, bin1, 3, 0, dec, &dl) && *(int *)dec == 1);
    CHECKERR(CryptDecodeObject(X509_ASN_ENCODING, X509_INTEGER, bin1, 3, 0, dec, NULL), ERROR_INVALID_PARAMETER);
}
static void test_times(void)
{
    static const BYTE t2005[] = { 0x17, 0x0d, '0', '5', '0', '6', '0', '6', '1', '6', '1', '0', '0', '0', 'Z' };
    static const BYTE t1945[] = { 0x18, 0x0f, '1', '9', '4', '5', '0', '6', '0', '6', '1', '6', '1', '0', '0', '0', 'Z' };
    static const BYTE t1945_tz[] = { 0x18, 0x13, '1', '9', '4', '5', '0', '6', '0', '6', '1', '6', '1', '0', '0', '0', '-', '0', '1', '1', '5' };
    static const BYTE t1945_ms[] = { 0x18, 0x13, '1', '9', '4', '5', '0', '6', '0', '6', '1', '6', '1', '0', '0', '0', '.', '9', '9', '9', 'Z' };
    static const BYTE bad[] = { 0x18, 0x0f, 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'Z' };
    SYSTEMTIME st = { 2005, 6, 1, 6, 16, 10, 0, 0 };
    FILETIME ft, back; BYTE buf[32]; DWORD n = sizeof buf, bl = sizeof back;
    SystemTimeToFileTime(&st, &ft);
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, &ft, 0, NULL, buf, &n) && n == sizeof t2005 && memeq(buf, t2005, n));
    n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, szOID_RSA_signingTime, &ft, 0, NULL, buf, &n) && n == sizeof t2005 && memeq(buf, t2005, n));
    SYSTEMTIME s45 = { 1945, 6, 1, 6, 16, 10, 0, 0 };
    SystemTimeToFileTime(&s45, &ft);
    n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, &ft, 0, NULL, buf, &n) && n == sizeof t1945 && memeq(buf, t1945, n));
    /* 2145: GeneralizedTime (also on 32-bit, where time_t ends in 2038) */
    static const BYTE t2145[] = { 0x18, 0x0f, '2', '1', '4', '5', '0', '6', '0', '6', '1', '6', '1', '0', '0', '0', 'Z' };
    ULONGLONG v2145 = 0x2625ff7df373c00ull; FILETIME f2145 = { (DWORD)v2145, (DWORD)(v2145 >> 32) }, b2145; DWORD b2l = sizeof b2145;
    n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, &f2145, 0, NULL, buf, &n) && n == sizeof t2145 && memeq(buf, t2145, n));
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, t2145, sizeof t2145, 0, NULL, &b2145, &b2l) && !memcmp(&b2145, &f2145, sizeof f2145));
    n = sizeof buf;   /* PKCS_UTC_TIME cannot hold 1945 */
    CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, PKCS_UTC_TIME, &ft, 0, NULL, buf, &n), CRYPT_E_BAD_ENCODE);
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, t1945, sizeof t1945, 0, NULL, &back, &bl) && !memcmp(&back, &ft, sizeof ft));
    SYSTEMTIME s2; bl = sizeof back;
    SYSTEMTIME s1455 = { 1945, 6, 1, 6, 14, 55, 0, 0 }; FILETIME f1455; SystemTimeToFileTime(&s1455, &f1455);
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, t1945_tz, sizeof t1945_tz, 0, NULL, &back, &bl) && !memcmp(&back, &f1455, sizeof back));   /* Windows adds the offset (Wine's tests) */
    /* bug (kernel32): FileTimeToSystemTime turned times before 1970 into garbage */
    CHECK(FileTimeToSystemTime(&back, &s2) && s2.wYear == 1945 && s2.wMonth == 6 && s2.wDay == 6 && s2.wHour == 14 && s2.wMinute == 55);
    bl = sizeof back;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, t1945_ms, sizeof t1945_ms, 0, NULL, &back, &bl) && FileTimeToSystemTime(&back, &s2) && s2.wMilliseconds == 999);
    bl = sizeof back;
    CHECKERR(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, bad, sizeof bad, 0, NULL, &back, &bl), CRYPT_E_ASN1_CORRUPT);
    bl = sizeof back;   /* PKCS_UTC_TIME takes no GeneralizedTime */
    CHECKERR(CryptDecodeObjectEx(X509_ASN_ENCODING, PKCS_UTC_TIME, t1945, sizeof t1945, 0, NULL, &back, &bl), CRYPT_E_ASN1_BADTAG);
}
static const BYTE encodedRDNAttrs[] = {
0x30,0x81,0x96,0x31,0x81,0x93,0x30,0x09,0x06,0x03,0x55,0x04,0x06,0x13,0x02,0x55,0x53,0x30,0x10,0x06,0x03,0x55,0x04,0x03,0x13,0x09,0x6c,0x6f,0x63,0x61,0x6c,0x68,
0x6f,0x73,0x74,0x30,0x10,0x06,0x03,0x55,0x04,0x08,0x13,0x09,0x4d,0x69,0x6e,0x6e,0x65,0x73,0x6f,0x74,0x61,0x30,0x12,0x06,0x03,0x55,0x04,0x07,0x13,0x0b,0x4d,0x69,
0x6e,0x6e,0x65,0x61,0x70,0x6f,0x6c,0x69,0x73,0x30,0x12,0x06,0x03,0x55,0x04,0x0a,0x13,0x0b,0x43,0x6f,0x64,0x65,0x57,0x65,0x61,0x76,0x65,0x72,0x73,0x30,0x17,0x06,
0x03,0x55,0x04,0x0b,0x13,0x10,0x57,0x69,0x6e,0x65,0x20,0x44,0x65,0x76,0x65,0x6c,0x6f,0x70,0x6d,0x65,0x6e,0x74,0x30,0x21,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,
0x01,0x09,0x01,0x16,0x14,0x61,0x72,0x69,0x63,0x40,0x63,0x6f,0x64,0x65,0x77,0x65,0x61,0x76,0x65,0x72,0x73,0x2e,0x63,0x6f,0x6d };
static void test_names(void)
{
    /* one RDN of seven attributes: DER sorts the SET */
    static char o_c[] = "2.5.4.6", o_st[] = "2.5.4.8", o_l[] = "2.5.4.7", o_o[] = "2.5.4.10", o_ou[] = "2.5.4.11", o_cn[] = "2.5.4.3", o_e[] = "1.2.840.113549.1.9.1";
    CERT_RDN_ATTR a[] = {
        { o_c, CERT_RDN_PRINTABLE_STRING, { 2, (BYTE *)"US" } }, { o_st, CERT_RDN_PRINTABLE_STRING, { 9, (BYTE *)"Minnesota" } },
        { o_l, CERT_RDN_PRINTABLE_STRING, { 11, (BYTE *)"Minneapolis" } }, { o_o, CERT_RDN_PRINTABLE_STRING, { 11, (BYTE *)"CodeWeavers" } },
        { o_ou, CERT_RDN_PRINTABLE_STRING, { 16, (BYTE *)"Wine Development" } }, { o_cn, CERT_RDN_PRINTABLE_STRING, { 9, (BYTE *)"localhost" } },
        { o_e, CERT_RDN_IA5_STRING, { 20, (BYTE *)"aric@codeweavers.com" } } };
    CERT_RDN rdn = { 7, a }; CERT_NAME_INFO ni = { 1, &rdn };
    BYTE buf[512]; DWORD n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_NAME, &ni, 0, NULL, buf, &n) && n == sizeof encodedRDNAttrs && memeq(buf, encodedRDNAttrs, n));
    /* decode: values as bytes, in the sorted order */
    CERT_NAME_INFO *dec = NULL; DWORD dl = 0;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_NAME, encodedRDNAttrs, sizeof encodedRDNAttrs, CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &dl) && dec);
    if (dec) {
        CHECK(dec->cRDN == 1 && dec->rgRDN[0].cRDNAttr == 7);
        CHECK(!strcmp(dec->rgRDN[0].rgRDNAttr[1].pszObjId, o_cn) && dec->rgRDN[0].rgRDNAttr[1].dwValueType == CERT_RDN_PRINTABLE_STRING &&
              dec->rgRDN[0].rgRDNAttr[1].Value.cbData == 9 && memeq(dec->rgRDN[0].rgRDNAttr[1].Value.pbData, "localhost", 9));
        CHECK(dec->rgRDN[0].rgRDNAttr[6].dwValueType == CERT_RDN_IA5_STRING);
        LocalFree(dec);
    }
    /* X509_UNICODE_NAME: UTF-16 values (NUL-terminated, cbData without the NUL) */
    CERT_NAME_INFO *u = NULL;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_UNICODE_NAME, encodedRDNAttrs, sizeof encodedRDNAttrs, CRYPT_DECODE_ALLOC_FLAG, NULL, &u, &dl) && u);
    if (u) {
        CHECK(u->rgRDN[0].rgRDNAttr[1].Value.cbData == 18 && !wcscmp((WCHAR *)u->rgRDN[0].rgRDNAttr[1].Value.pbData, L"localhost"));
        /* and back: the same bytes */
        n = sizeof buf;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_UNICODE_NAME, u, 0, NULL, buf, &n) && n == sizeof encodedRDNAttrs && memeq(buf, encodedRDNAttrs, n));
        LocalFree(u);
    }
    /* unicode encoding: a value that is not printable fails with its RDN/attribute/character index */
    WCHAR bad[] = L"a*b";
    CERT_RDN_ATTR ua = { o_cn, CERT_RDN_PRINTABLE_STRING, { 0, (BYTE *)bad } };
    CERT_RDN ur = { 1, &ua }; CERT_NAME_INFO uni = { 1, &ur };
    n = sizeof buf;
    CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_UNICODE_NAME, &uni, 0, NULL, buf, &n), CRYPT_E_INVALID_PRINTABLE_STRING);
    CHECK(n == 1);   /* the bad character's index */
    /* CERT_RDN_ANY_TYPE in X509_NAME is not allowed */
    CERT_RDN_ATTR anyt = { o_cn, CERT_RDN_ANY_TYPE, { 1, (BYTE *)"x" } };
    CERT_RDN ar = { 1, &anyt }; CERT_NAME_INFO ani = { 1, &ar };
    n = sizeof buf;
    CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_NAME, &ani, 0, NULL, buf, &n), E_INVALIDARG);
    /* CertNameToStr / CertStrToName round trip */
    CERT_NAME_BLOB nb = { sizeof encodedRDNAttrs, (BYTE *)encodedRDNAttrs };
    WCHAR s[256];
    DWORD len = CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_X500_NAME_STR, s, 256);
    CHECK(len == wcslen(s) + 1 && !wcscmp(s, L"C=US + CN=localhost + S=Minnesota + L=Minneapolis + O=CodeWeavers + OU=Wine Development + E=aric@codeweavers.com"));
    len = CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_SIMPLE_NAME_STR, s, 256);
    CHECK(!wcscmp(s, L"US + localhost + Minnesota + Minneapolis + CodeWeavers + Wine Development + aric@codeweavers.com"));
    len = CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_OID_NAME_STR | CERT_NAME_STR_NO_PLUS_FLAG, s, 256);
    CHECK(!wcsncmp(s, L"2.5.4.6=US 2.5.4.3=localhost", 27));
    char sa[256];
    /* too small: the A form fills the buffer and then empties it, returning 1 (Windows) */
    memset(sa, 0xcc, sizeof sa);
    DWORD la = CertNameToStrA(X509_ASN_ENCODING, &nb, CERT_X500_NAME_STR, sa, 10);
    CHECK(la == 1 && !sa[0] && !strncmp(sa + 1, "=US + CN", 8));
    CHECK(CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_X500_NAME_STR, NULL, 0) == wcslen(L"C=US + CN=localhost + S=Minnesota + L=Minneapolis + O=CodeWeavers + OU=Wine Development + E=aric@codeweavers.com") + 1);
    CHECK(CertNameToStrW(X509_ASN_ENCODING, NULL, CERT_X500_NAME_STR, s, 256) == 1 && !s[0]);   /* no name: an empty string */
    /* the A forms are in the ANSI code page, 1252 for the runner's en-US (bug: UTF-8) */
    if (GetACP() == 1252) {
        BYTE ew[64], ea[64]; DWORD lw = sizeof ew, lA = sizeof ea; char an[64]; LPCSTR aerr = NULL;
        CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Caf\x00e9", CERT_X500_NAME_STR, NULL, ew, &lw, NULL));
        CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=Caf\xe9", CERT_X500_NAME_STR, NULL, ea, &lA, NULL) && lA == lw && !memcmp(ea, ew, lw));
        CERT_NAME_BLOB cb = { lw, ew };
        CHECK(CertNameToStrA(X509_ASN_ENCODING, &cb, CERT_X500_NAME_STR, an, sizeof an) == 8 && !strcmp(an, "CN=Caf\xe9"));
        lA = sizeof ea;
        CHECK(!CertStrToNameA(X509_ASN_ENCODING, "CN=\xe9\xe9, BOGUS=y", CERT_X500_NAME_STR, NULL, ea, &lA, &aerr) && aerr && !strncmp(aerr, "BOGUS", 5));
    }
    BYTE enc[256]; DWORD el = sizeof enc; LPCWSTR err = NULL;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Juan Lang, O=\"Wine, Inc.\", C=US", CERT_X500_NAME_STR, NULL, enc, &el, &err));
    CERT_NAME_BLOB eb = { el, enc };
    len = CertNameToStrW(X509_ASN_ENCODING, &eb, CERT_X500_NAME_STR, s, 256);
    CHECK(!wcscmp(s, L"CN=Juan Lang, O=\"Wine, Inc.\", C=US"));
    len = CertNameToStrW(X509_ASN_ENCODING, &eb, CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG, s, 256);
    CHECK(!wcscmp(s, L"C=US, O=\"Wine, Inc.\", CN=Juan Lang"));
    el = sizeof enc;
    CHECKERR(CertStrToNameW(X509_ASN_ENCODING, L"CN=x, BOGUS=y", CERT_X500_NAME_STR, NULL, enc, &el, &err), CRYPT_E_INVALID_X500_STRING);
    CHECK(err && !wcsncmp(err, L"BOGUS", 5));
    el = sizeof enc;
    CHECKERR(CertStrToNameW(X509_ASN_ENCODING, L"CN=\"unterminated", CERT_X500_NAME_STR, NULL, enc, &el, &err), CRYPT_E_INVALID_X500_STRING);
    el = sizeof enc;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, NULL, CERT_X500_NAME_STR, NULL, enc, &el, NULL) && el == 2);   /* Win11 26100: NULL is empty X.500 name */
    el = 4;
    CHECKERR(CertStrToNameW(X509_ASN_ENCODING, L"CN=Juan Lang", CERT_X500_NAME_STR, NULL, enc, &el, NULL), ERROR_MORE_DATA);
    CHECK(el > 4);
    /* A variant and OIDs */
    el = sizeof enc; const char *aerr = NULL;
    CHECK(CertStrToNameA(X509_ASN_ENCODING, "OID.2.5.4.3=a+2.5.4.10=b", CERT_X500_NAME_STR, NULL, enc, &el, &aerr));
    eb.cbData = el;
    CertNameToStrA(X509_ASN_ENCODING, &eb, CERT_X500_NAME_STR, sa, 256);
    CHECK(!strcmp(sa, "CN=a + O=b"));
    el = sizeof enc;
    CHECKERR(CertStrToNameA(X509_ASN_ENCODING, "CN=a, XX=b", CERT_X500_NAME_STR, NULL, enc, &el, &aerr), CRYPT_E_INVALID_X500_STRING);
    CHECK(aerr && !strncmp(aerr, "XX", 2));
    /* CertRDNValueToStr */
    CERT_RDN_VALUE_BLOB vb = { 9, (BYTE *)"localhost" };
    CHECK(CertRDNValueToStrW(CERT_RDN_PRINTABLE_STRING, &vb, s, 256) == 10 && !wcscmp(s, L"localhost"));
    CHECK(CertRDNValueToStrA(CERT_RDN_PRINTABLE_STRING, &vb, sa, 4) == 1 && !sa[0] && !strncmp(sa + 1, "oca", 3));   /* too small: as CertNameToStrA */
    CHECK(CertRDNValueToStrW(CERT_RDN_PRINTABLE_STRING, NULL, s, 256) == 1 && !s[0]);
}
static void test_extensions_asn1(void)
{
    BYTE buf[512]; DWORD n;
    /* basic constraints 2 */
    CERT_BASIC_CONSTRAINTS2_INFO bc = { TRUE, TRUE, 1 }, *bcd = NULL; DWORD bl;
    static const BYTE bc_enc[] = { 0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x01 };
    n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, 0, NULL, buf, &n) && n == sizeof bc_enc && memeq(buf, bc_enc, n));
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, szOID_BASIC_CONSTRAINTS2, bc_enc, sizeof bc_enc, CRYPT_DECODE_ALLOC_FLAG, NULL, &bcd, &bl) && bcd && bcd->fCA && bcd->fPathLenConstraint && bcd->dwPathLenConstraint == 1);
    LocalFree(bcd);
    static const BYTE empty_seq[] = { 0x30, 0x00 };
    CERT_BASIC_CONSTRAINTS2_INFO bz = { 0 }; bl = sizeof bz;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, empty_seq, 2, 0, NULL, &bz, &bl) && !bz.fCA && !bz.fPathLenConstraint);
    /* alternative names: DNS, URL, IP; a non-IA5 DNS name fails with the entry index in the size */
    WCHAR dns[] = L"www.example.test", url[] = L"http://x/";
    BYTE ip[4] = { 127, 0, 0, 1 };
    CERT_ALT_NAME_ENTRY e[3]; memset(e, 0, sizeof e);
    e[0].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME; e[0].pwszDNSName = dns;
    e[1].dwAltNameChoice = CERT_ALT_NAME_URL; e[1].pwszURL = url;
    e[2].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS; e[2].IPAddress.cbData = 4; e[2].IPAddress.pbData = ip;
    CERT_ALT_NAME_INFO ai = { 3, e }, *ad = NULL;
    n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &ai, 0, NULL, buf, &n) && buf[0] == 0x30 && buf[2] == 0x82);
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, szOID_SUBJECT_ALT_NAME2, buf, n, CRYPT_DECODE_ALLOC_FLAG, NULL, &ad, &bl) && ad && ad->cAltEntry == 3 &&
          !wcscmp(ad->rgAltEntry[0].pwszDNSName, dns) && !wcscmp(ad->rgAltEntry[1].pwszURL, url) && ad->rgAltEntry[2].IPAddress.cbData == 4);
    LocalFree(ad);
    WCHAR baddns[] = L"a\x00e9";
    e[1].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME; e[1].pwszDNSName = baddns;
    n = sizeof buf;
    CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &ai, 0, NULL, buf, &n), CRYPT_E_INVALID_IA5_STRING);
    CHECK(n == ((1 << 16) | 1));   /* entry 1, character 1 */
    e[1].dwAltNameChoice = 99;
    CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &ai, 0, NULL, buf, &n), E_INVALIDARG);
    /* enhanced key usage */
    LPSTR ekus[] = { (LPSTR)szOID_PKIX_KP_SERVER_AUTH, (LPSTR)szOID_PKIX_KP_CLIENT_AUTH };
    CERT_ENHKEY_USAGE eku = { 2, ekus }, *ed = NULL;
    n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, &eku, 0, NULL, buf, &n));
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, buf, n, CRYPT_DECODE_ALLOC_FLAG, NULL, &ed, &bl) && ed && ed->cUsageIdentifier == 2 && !strcmp(ed->rgpszUsageIdentifier[1], szOID_PKIX_KP_CLIENT_AUTH));
    LocalFree(ed);
    LPSTR badoid[] = { (LPSTR)"1.2.x" };
    CERT_ENHKEY_USAGE bad = { 1, badoid };
    n = sizeof buf;
    CHECK(!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, &bad, 0, NULL, buf, &n));
    /* octets, bits, key usage */
    CRYPT_DATA_BLOB ob = { 3, (BYTE *)"abc" }; n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, &ob, 0, NULL, buf, &n) && n == 5 && memeq(buf, "\x04\x03" "abc", 5));
    BYTE ku = CERT_DIGITAL_SIGNATURE_KEY_USAGE | CERT_KEY_ENCIPHERMENT_KEY_USAGE;
    CRYPT_BIT_BLOB kb = { 1, &ku, 0 }; n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BITS, &kb, 0, NULL, buf, &n) && n == 4 && memeq(buf, "\x03\x02\x00\xa0", 4));
    n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BITS_WITHOUT_TRAILING_ZEROES, &kb, 0, NULL, buf, &n) && n == 4 && memeq(buf, "\x03\x02\x05\xa0", 4));
    CRYPT_BIT_BLOB kd; BYTE kdb[64]; bl = sizeof kdb;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_KEY_USAGE, (const BYTE *)"\x03\x02\x05\xa0", 4, 0, NULL, kdb, &bl) && (kd = *(CRYPT_BIT_BLOB *)kdb, kd.cbData == 1 && kd.cUnusedBits == 5 && kd.pbData[0] == 0xa0));
    /* sequence of any, content info, object identifier */
    CRYPT_DER_BLOB items[2] = { { 3, (BYTE *)"\x02\x01\x01" }, { 2, (BYTE *)"\x05\x00" } };
    CRYPT_SEQUENCE_OF_ANY soa = { 2, items };
    n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_SEQUENCE_OF_ANY, &soa, 0, NULL, buf, &n) && n == 7 && memeq(buf, "\x30\x05\x02\x01\x01\x05\x00", 7));
    LPSTR oid = (LPSTR)szOID_RSA_RSA, *od = NULL; n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_OBJECT_IDENTIFIER, &oid, 0, NULL, buf, &n) && n == 11 && buf[0] == 6);
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OBJECT_IDENTIFIER, buf, n, CRYPT_DECODE_ALLOC_FLAG, NULL, &od, &bl) && od && !strcmp(*od, szOID_RSA_RSA));
    LocalFree(od);
    /* name value: BMP strings decode to UTF-16 */
    static const BYTE bmp[] = { 0x1e, 0x04, 0x00, 'h', 0x00, 'i' };
    CERT_NAME_VALUE *nv = NULL;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_NAME_VALUE, bmp, sizeof bmp, CRYPT_DECODE_ALLOC_FLAG, NULL, &nv, &bl) && nv && nv->dwValueType == CERT_RDN_BMP_STRING &&
          nv->Value.cbData == 4 && !memcmp(nv->Value.pbData, L"hi", 4));
    LocalFree(nv);
    /* CRL distribution points */
    CRL_DIST_POINT dp; memset(&dp, 0, sizeof dp);
    CERT_ALT_NAME_ENTRY ue = { CERT_ALT_NAME_URL }; ue.pwszURL = url;
    dp.DistPointName.dwDistPointNameChoice = CRL_DIST_POINT_FULL_NAME; dp.DistPointName.FullName.cAltEntry = 1; dp.DistPointName.FullName.rgAltEntry = &ue;
    CRL_DIST_POINTS_INFO dpi = { 1, &dp }, *dpd = NULL;
    n = sizeof buf;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CRL_DIST_POINTS, &dpi, 0, NULL, buf, &n));
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, szOID_CRL_DIST_POINTS, buf, n, CRYPT_DECODE_ALLOC_FLAG, NULL, &dpd, &bl) && dpd && dpd->cDistPoint == 1 &&
          dpd->rgDistPoint[0].DistPointName.dwDistPointNameChoice == 1 && !wcscmp(dpd->rgDistPoint[0].DistPointName.FullName.rgAltEntry[0].pwszURL, url));
    LocalFree(dpd);
    CRL_DIST_POINT empty; memset(&empty, 0, sizeof empty);
    CRL_DIST_POINTS_INFO edpi = { 1, &empty }; n = sizeof buf;
    /* Windows: one empty point encodes as an empty SEQUENCE, no points at all is E_INVALIDARG */
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CRL_DIST_POINTS, &edpi, 0, NULL, buf, &n) && n == 4 && memeq(buf, "\x30\x02\x30\x00", 4));
    edpi.cDistPoint = 0; n = sizeof buf;
    CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CRL_DIST_POINTS, &edpi, 0, NULL, buf, &n), E_INVALIDARG);
    /* RSA public key blob round trip */
    PCCERT_CONTEXT leaf = CertCreateCertificateContext(X509_ASN_ENCODING, fx_leaf_der, sizeof fx_leaf_der);
    BYTE *blob = NULL; DWORD blen = 0;
    CHECK(leaf && CryptDecodeObjectEx(X509_ASN_ENCODING, RSA_CSP_PUBLICKEYBLOB, leaf->pCertInfo->SubjectPublicKeyInfo.PublicKey.pbData, leaf->pCertInfo->SubjectPublicKeyInfo.PublicKey.cbData,
                                      CRYPT_DECODE_ALLOC_FLAG, NULL, &blob, &blen) && blob && blen == 20 + 256);
    if (blob) {
        CHECK(blob[0] == PUBLICKEYBLOB && *(DWORD *)(blob + 8) == 0x31415352 && *(DWORD *)(blob + 12) == 2048 && *(DWORD *)(blob + 16) == 65537);
        n = sizeof buf;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, RSA_CSP_PUBLICKEYBLOB, blob, 0, NULL, buf, &n) && n == leaf->pCertInfo->SubjectPublicKeyInfo.PublicKey.cbData &&
              memeq(buf, leaf->pCertInfo->SubjectPublicKeyInfo.PublicKey.pbData, n));
        blob[0] = PRIVATEKEYBLOB; n = sizeof buf;
        CHECK(!CryptEncodeObjectEx(X509_ASN_ENCODING, RSA_CSP_PUBLICKEYBLOB, blob, 0, NULL, buf, &n));   /* wrong blob type */
        LocalFree(blob);
    }
    /* PKCS_RSA_PRIVATE_KEY -> PRIVATEKEYBLOB -> back to the same DER */
    BYTE *priv = NULL; DWORD pl = 0;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, PKCS_RSA_PRIVATE_KEY, fx_leaf_rsa, sizeof fx_leaf_rsa, CRYPT_DECODE_ALLOC_FLAG, NULL, &priv, &pl) && priv &&
          priv[0] == PRIVATEKEYBLOB && *(DWORD *)(priv + 8) == 0x32415352 && pl == 20 + 256 * 2 + 128 * 5);
    if (priv) {
        BYTE *re = NULL; DWORD rl = 0;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, PKCS_RSA_PRIVATE_KEY, priv, CRYPT_ENCODE_ALLOC_FLAG, NULL, &re, &rl) && rl == sizeof fx_leaf_rsa && memeq(re, fx_leaf_rsa, rl));
        LocalFree(re); LocalFree(priv);
    }
    /* the certificate itself: X509_CERT and X509_CERT_TO_BE_SIGNED (which also takes the signed form) */
    CERT_SIGNED_CONTENT_INFO *sc = NULL;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CERT, fx_leaf_der, sizeof fx_leaf_der, CRYPT_DECODE_ALLOC_FLAG, NULL, &sc, &bl) && sc &&
          !strcmp(sc->SignatureAlgorithm.pszObjId, szOID_RSA_SHA256RSA) && sc->Signature.cbData == 256);
    if (sc) {
        n = sizeof buf;
        BYTE *re = NULL; DWORD rl = 0;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CERT, sc, CRYPT_ENCODE_ALLOC_FLAG, NULL, &re, &rl) && rl == sizeof fx_leaf_der && memeq(re, fx_leaf_der, rl));
        LocalFree(re);
        CERT_INFO *ci = NULL;
        CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, sc->ToBeSigned.pbData, sc->ToBeSigned.cbData, CRYPT_DECODE_ALLOC_FLAG, NULL, &ci, &bl) && ci &&
              ci->dwVersion == CERT_V3 && ci->SerialNumber.cbData == 2 && ci->SerialNumber.pbData[0] == 0x01 && ci->SerialNumber.pbData[1] == 0x10 && ci->cExtension == 7);
        if (ci) {
            re = NULL;
            CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, ci, CRYPT_ENCODE_ALLOC_FLAG, NULL, &re, &rl) && rl == sc->ToBeSigned.cbData && memeq(re, sc->ToBeSigned.pbData, rl));
            LocalFree(re); LocalFree(ci);
        }
        LocalFree(sc);
    }
    CertFreeCertificateContext(leaf);
    /* CryptFormatObject: a hex dump for unknown types, a readable form for known ones */
    WCHAR fo[256]; DWORD fl = sizeof fo;
    CHECK(CryptFormatObject(X509_ASN_ENCODING, 0, 0, NULL, szOID_BASIC_CONSTRAINTS2, bc_enc, sizeof bc_enc, fo, &fl) && !wcscmp(fo, L"Subject Type=CA, Path Length Constraint=1"));
    fl = sizeof fo;
    CHECK(CryptFormatObject(X509_ASN_ENCODING, 0, 0, NULL, "1.2.3", (const BYTE *)"\x01\xab", 2, fo, &fl) && !wcscmp(fo, L"01 ab"));
    fl = 2;
    CHECKERR(CryptFormatObject(X509_ASN_ENCODING, 0, 0, NULL, "1.2.3", (const BYTE *)"\x01\xab", 2, fo, &fl), ERROR_MORE_DATA);
    /* no formatter for other encodings, none without the hex fallback, structured formatters reject empty input */
    fl = sizeof fo;
    CHECKERR(CryptFormatObject(0, 0, 0, NULL, "1.2.3", (const BYTE *)"\x01\xab", 2, fo, &fl), ERROR_FILE_NOT_FOUND);
    CHECKERR(CryptFormatObject(X509_ASN_ENCODING, 0, CRYPT_FORMAT_STR_NO_HEX, NULL, "1.2.3", (const BYTE *)"\x01\xab", 2, fo, &fl), ERROR_FILE_NOT_FOUND);
    CHECKERR(CryptFormatObject(X509_ASN_ENCODING, 0, 0, NULL, szOID_AUTHORITY_KEY_IDENTIFIER2, NULL, 0, NULL, &fl), E_INVALIDARG);
    fl = sizeof fo;
    CHECK(CryptFormatObject(X509_ASN_ENCODING, 0, CRYPT_FORMAT_STR_NO_HEX, NULL, szOID_BASIC_CONSTRAINTS2, bc_enc, sizeof bc_enc, fo, &fl));
    /* I_CryptGetDefaultCryptProv: 0 or a real ALG_ID; I_CryptInstallOssGlobal handles start at 9 */
    HCRYPTPROV (WINAPI *defprov)(DWORD) = (void *)GetProcAddress(GetModuleHandleA("crypt32.dll"), "I_CryptGetDefaultCryptProv");
    SetLastError(0xdeadbeef);
    CHECK(defprov && !defprov(0xdeadbeef) && GetLastError() == E_INVALIDARG);
    SetLastError(0xdeadbeef);
    CHECK(defprov && !defprov(PROV_RSA_FULL) && GetLastError() == E_INVALIDARG);
    HCRYPTPROV sha_prov = defprov ? defprov(CALG_SHA1) : 0;
    CHECK(sha_prov != 0);
    if (sha_prov) CryptReleaseContext(sha_prov, 0);
    DWORD (WINAPI *oss)(DWORD, DWORD, DWORD) = (void *)GetProcAddress(GetModuleHandleA("crypt32.dll"), "I_CryptInstallOssGlobal");
    DWORD h1 = oss ? oss(1, 2, 3) : 0, h2 = oss ? oss(4, 5, 6) : 0;
    CHECK(h1 >= 9 && h2 == h1 + 1);
    /* ENUMERATED is unsigned; BER constructed OCTET STRINGs; UTCTime needs minutes, its offset not; NULL OIDs */
    {
        int ev = (int)0xffffff80, dv = 0; BYTE eb[32]; DWORD el = sizeof eb, dl = sizeof dv;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ENUMERATED, &ev, 0, NULL, eb, &el) && el == 7 && memeq(eb, "\x0a\x05\x00\xff\xff\xff\x80", 7));
        CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ENUMERATED, eb, el, 0, NULL, &dv, &dl) && dv == -128);
        static const BYTE coct[] = { 0x24, 0x80, 0x04, 0x02, 'h', 'i', 0, 0 }, badend[] = { 0x24, 0x80, 0x04, 0x02, 'h', 'i', 0, 1 };
        CRYPT_DATA_BLOB *ob = NULL; DWORD ol = 0;
        CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, coct, sizeof coct, CRYPT_DECODE_ALLOC_FLAG, NULL, &ob, &ol) &&
              ob && ob->cbData == 2 && memeq(ob->pbData, "hi", 2));
        LocalFree(ob);
        ob = (CRYPT_DATA_BLOB *)1;
        CHECKERR(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, badend, sizeof badend, CRYPT_DECODE_ALLOC_FLAG, NULL, &ob, &ol), CRYPT_E_ASN1_CORRUPT);
        CHECK(ob == NULL);   /* no stale pointer after a failed decode */
        static const BYTE utc_off[] = { 0x17, 0x0d, '4', '5', '0', '6', '0', '6', '1', '6', '1', '0', '+', '0', '1' };
        static const BYTE utc_hour[] = { 0x17, 0x08, '4', '5', '0', '6', '0', '6', '1', '6' };
        FILETIME ft; DWORD fl2 = sizeof ft;
        CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, PKCS_UTC_TIME, utc_off, sizeof utc_off, 0, NULL, &ft, &fl2));
        CHECKERR(CryptDecodeObjectEx(X509_ASN_ENCODING, PKCS_UTC_TIME, utc_hour, sizeof utc_hour, 0, NULL, &ft, &fl2), CRYPT_E_ASN1_CORRUPT);
        CRYPT_ATTRIBUTE at = { NULL, 0, NULL };
        el = sizeof eb;
        CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, PKCS_ATTRIBUTE, &at, 0, NULL, eb, &el), E_INVALIDARG);
        /* a public key without algorithm parameters gets NULL ones (the certificate's own copy does not) */
        CERT_PUBLIC_KEY_INFO pki = { { (LPSTR)"1.2.3", { 0, NULL } }, { 0, NULL, 0 } };
        el = sizeof eb;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, &pki, 0, NULL, eb, &el) && el == 13 && eb[8] == 0x05 && eb[9] == 0);
        /* a CTL subject algorithm gets NULL parameters after an OID, none when the OID is missing */
        CTL_INFO cti; memset(&cti, 0, sizeof cti);
        cti.SubjectAlgorithm.pszObjId = (LPSTR)"1.2.3";
        el = sizeof eb;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, PKCS_CTL, &cti, 0, NULL, eb, &el) && el > 8 &&
              !memcmp(eb + el - 8, "\x30\x06\x06\x02\x2a\x03\x05\x00", 8));
        cti.SubjectAlgorithm.pszObjId = NULL;
        el = sizeof eb;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, PKCS_CTL, &cti, 0, NULL, eb, &el) && el > 4 &&
              !memcmp(eb + el - 4, "\x30\x02\x06\x00", 4));
        /* a signer info is a PKCS #7 structure */
        CMSG_SIGNER_INFO si; memset(&si, 0, sizeof si);
        si.Issuer.cbData = 2; si.Issuer.pbData = (BYTE *)"\x30\x00";
        el = sizeof eb;
        CHECKERR(CryptEncodeObjectEx(X509_ASN_ENCODING, PKCS7_SIGNER_INFO, &si, 0, NULL, eb, &el), E_INVALIDARG);
        el = sizeof eb;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, PKCS7_SIGNER_INFO, &si, 0, NULL, eb, &el));
    }
}
static void test_oid_info(void)
{
    PCCRYPT_OID_INFO oi = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)szOID_RSA_SHA256RSA, 0);
    CHECK(oi && oi->dwGroupId == CRYPT_SIGN_ALG_OID_GROUP_ID && oi->Algid == CALG_OID_INFO_CNG_ONLY && oi->ExtraInfo.cbData == 4 && !wcscmp(oi->pwszName, L"sha256RSA") && !wcscmp(oi->pwszCNGAlgid, L"SHA256"));
    DWORD alg = CALG_SHA1;
    oi = CryptFindOIDInfo(CRYPT_OID_INFO_ALGID_KEY, &alg, CRYPT_HASH_ALG_OID_GROUP_ID);
    CHECK(oi && !strcmp(oi->pszOID, szOID_OIWSEC_sha1));
    oi = CryptFindOIDInfo(CRYPT_OID_INFO_NAME_KEY, (void *)L"CN", CRYPT_RDN_ATTR_OID_GROUP_ID);
    CHECK(oi && !strcmp(oi->pszOID, szOID_COMMON_NAME));
    oi = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)szOID_PKIX_KP_SERVER_AUTH, CRYPT_ENHKEY_USAGE_OID_GROUP_ID);
    CHECK(oi && !wcscmp(oi->pwszName, L"Server Authentication"));
    CHECK(!CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)"1.2.3.4.5", 0));
    CHECK(!CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)szOID_COMMON_NAME, CRYPT_HASH_ALG_OID_GROUP_ID));   /* wrong group */
    CHECK(!CryptFindOIDInfo(99, (void *)szOID_COMMON_NAME, 0));
    CHECK(!CertAlgIdToOID(CALG_SHA_256) && !strcmp(CertAlgIdToOID(CALG_SHA1), szOID_OIWSEC_sha1) &&
          CertOIDToAlgId(szOID_NIST_sha256) == CALG_OID_INFO_CNG_ONLY && CertOIDToAlgId(szOID_RSA_SHA1RSA) == CALG_SHA1 &&
          !CertOIDToAlgId("1.2.3") && !CertAlgIdToOID(0x1234));
}

/* ================================================================== contexts and stores */
static PCCERT_CONTEXT mk(const BYTE *d, DWORD n) { return CertCreateCertificateContext(X509_ASN_ENCODING, d, n); }
static int count_certs(HCERTSTORE s) { int n = 0; PCCERT_CONTEXT c = NULL; while ((c = CertEnumCertificatesInStore(s, c))) n++; return n; }
static void test_contexts(void)
{
    PCCERT_CONTEXT c = mk(fx_leaf_der, sizeof fx_leaf_der);
    CHECK(c && c->dwCertEncodingType == X509_ASN_ENCODING && c->cbCertEncoded == sizeof fx_leaf_der && c->pCertInfo && c->hCertStore);
    if (!c) return;
    CHECK(c->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId && !strcmp(c->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId, szOID_RSA_RSA));
    /* trailing garbage after the certificate is ignored */
    BYTE extra[sizeof fx_leaf_der + 4]; memcpy(extra, fx_leaf_der, sizeof fx_leaf_der); memset(extra + sizeof fx_leaf_der, 0xcc, 4);
    PCCERT_CONTEXT c2 = mk(extra, sizeof extra);
    CHECK(c2 && c2->cbCertEncoded == sizeof fx_leaf_der);
    CertFreeCertificateContext(c2);
    CHECKERR(CertCreateCertificateContext(0, fx_leaf_der, sizeof fx_leaf_der), E_INVALIDARG);
    CHECKERR(CertCreateCertificateContext(X509_ASN_ENCODING, NULL, 0), CRYPT_E_ASN1_EOD);
    CHECKERR(CertCreateCertificateContext(X509_ASN_ENCODING, fx_leaf_der, 100), CRYPT_E_ASN1_EOD);
    CHECKERR(CertCreateCertificateContext(X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl), CRYPT_E_ASN1_BADTAG);   /* a CRL is not a certificate */
    /* duplicate/free reference counting */
    PCCERT_CONTEXT d = CertDuplicateCertificateContext(c);
    CHECK(d == c && CertFreeCertificateContext(d));
    CHECK(CertDuplicateCertificateContext(NULL) == NULL && CertFreeCertificateContext(NULL));
    /* CRL contexts */
    PCCRL_CONTEXT crl = CertCreateCRLContext(X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl);
    CHECK(crl && crl->pCrlInfo && crl->pCrlInfo->cCRLEntry == 1 && crl->pCrlInfo->rgCRLEntry[0].SerialNumber.cbData == 2 &&
          crl->pCrlInfo->rgCRLEntry[0].SerialNumber.pbData[0] == 0x04 && crl->pCrlInfo->rgCRLEntry[0].SerialNumber.pbData[1] == 0x10);
    CHECKERR(CertCreateCRLContext(0, NULL, 0), E_INVALIDARG);
    CHECKERR(CertCreateCRLContext(X509_ASN_ENCODING, NULL, 0), CRYPT_E_ASN1_EOD);
    CHECK(!CertCreateCRLContext(X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der));   /* a certificate is not a CRL */
    PCCRL_CONTEXT crl2 = CertDuplicateCRLContext(crl);
    CHECK(crl2 == crl && CertFreeCRLContext(crl2) && CertFreeCRLContext(NULL));
    /* CertCreateContext */
    PCCRL_CONTEXT crl3 = (PCCRL_CONTEXT)CertCreateContext(CERT_STORE_CRL_CONTEXT, X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl, 0, NULL);
    CHECK(crl3 && crl3->cbCrlEncoded == sizeof fx_inter_crl);
    CertFreeCRLContext(crl3);
    CHECKERR(CertCreateContext(7, X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl, 0, NULL), E_INVALIDARG);
    /* comparisons */
    PCCERT_CONTEXT e = mk(fx_expired_der, sizeof fx_expired_der);
    CHECK(CertCompareCertificateName(X509_ASN_ENCODING, &c->pCertInfo->Subject, &e->pCertInfo->Subject));
    CHECK(!CertCompareCertificate(X509_ASN_ENCODING, c->pCertInfo, e->pCertInfo) && CertCompareCertificate(X509_ASN_ENCODING, c->pCertInfo, c->pCertInfo));
    CHECK(CertComparePublicKeyInfo(X509_ASN_ENCODING, &c->pCertInfo->SubjectPublicKeyInfo, &e->pCertInfo->SubjectPublicKeyInfo));
    BYTE a1[] = { 1, 0x7f, 0 }, a2[] = { 1, 0x7f }, a3[] = { 1, 0x80, 0 }, a4[] = { 1, 0x80 };
    CRYPT_INTEGER_BLOB i1 = { 3, a1 }, i2 = { 2, a2 }, i3 = { 3, a3 }, i4 = { 2, a4 };
    CHECK(CertCompareIntegerBlob(&i1, &i2));
    CHECK(!CertCompareIntegerBlob(&i3, &i4));   /* Win11: signed two's complement LE (+0x8001 != -0x7fff) */
    a2[1] = 0x7e; CHECK(!CertCompareIntegerBlob(&i1, &i2));
    CHECK(CertGetPublicKeyLength(X509_ASN_ENCODING, &c->pCertInfo->SubjectPublicKeyInfo) == 2048);
    CHECKERR(CertGetPublicKeyLength(0, &c->pCertInfo->SubjectPublicKeyInfo), ERROR_FILE_NOT_FOUND);
    /* time validity */
    CHECK(CertVerifyTimeValidity(NULL, c->pCertInfo) == 0 && CertVerifyTimeValidity(NULL, e->pCertInfo) == 1);
    CHECK(CertVerifyTimeValidity(&e->pCertInfo->NotBefore, e->pCertInfo) == 0);
    FILETIME early = { 0, 0 };
    CHECK(CertVerifyTimeValidity(&early, c->pCertInfo) == -1);
    CHECK(CertVerifyCRLTimeValidity(NULL, crl->pCrlInfo) == 0 && CertVerifyCRLTimeValidity(&early, crl->pCrlInfo) == -1);
    PCCERT_CONTEXT inter = mk(fx_inter_der, sizeof fx_inter_der);
    CHECK(CertVerifyValidityNesting(c->pCertInfo, inter->pCertInfo) && !CertVerifyValidityNesting(inter->pCertInfo, c->pCertInfo));
    /* extensions */
    PCERT_EXTENSION ext = CertFindExtension(szOID_SUBJECT_ALT_NAME2, c->pCertInfo->cExtension, c->pCertInfo->rgExtension);
    CHECK(ext && !ext->fCritical);
    SetLastError(0xdeadbeef);   /* not found: NULL, last error untouched (as on Windows) */
    CHECK(!CertFindExtension("1.2.3", c->pCertInfo->cExtension, c->pCertInfo->rgExtension) && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!CertFindExtension(NULL, 0, NULL) && GetLastError() == 0xdeadbeef);
    CHECKERR(CertFindExtension(NULL, c->pCertInfo->cExtension, c->pCertInfo->rgExtension), E_INVALIDARG);
    BYTE usage[2];
    CHECK(CertGetIntendedKeyUsage(X509_ASN_ENCODING, c->pCertInfo, usage, 2) && usage[0] == (CERT_DIGITAL_SIGNATURE_KEY_USAGE | CERT_KEY_ENCIPHERMENT_KEY_USAGE) && usage[1] == 0);
    PCCERT_CONTEXT ev = mk(fx_ev_der, sizeof fx_ev_der);
    CHECK(!CertGetIntendedKeyUsage(X509_ASN_ENCODING, ev->pCertInfo, usage, 2) && usage[0] == 0);   /* no key usage extension */
    CHECKERR(CertGetIntendedKeyUsage(0, c->pCertInfo, usage, 2), E_INVALIDARG);
    /* enhanced key usage: extension, property, intersection */
    BYTE eb[256]; DWORD el = sizeof eb;
    CHECK(CertGetEnhancedKeyUsage(c, 0, (PCERT_ENHKEY_USAGE)eb, &el) && ((CERT_ENHKEY_USAGE *)eb)->cUsageIdentifier == 2);
    el = sizeof eb;
    CHECK(CertGetEnhancedKeyUsage(inter, 0, (PCERT_ENHKEY_USAGE)eb, &el) && ((CERT_ENHKEY_USAGE *)eb)->cUsageIdentifier == 0 && GetLastError() == CRYPT_E_NOT_FOUND);   /* valid for everything */
    CHECK(CertAddEnhancedKeyUsageIdentifier(c, szOID_PKIX_KP_SERVER_AUTH));
    el = sizeof eb;
    CHECK(CertGetEnhancedKeyUsage(c, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, (PCERT_ENHKEY_USAGE)eb, &el) && ((CERT_ENHKEY_USAGE *)eb)->cUsageIdentifier == 1);
    el = sizeof eb;
    CHECK(CertGetEnhancedKeyUsage(c, 0, (PCERT_ENHKEY_USAGE)eb, &el) && ((CERT_ENHKEY_USAGE *)eb)->cUsageIdentifier == 1 && !strcmp(((CERT_ENHKEY_USAGE *)eb)->rgpszUsageIdentifier[0], szOID_PKIX_KP_SERVER_AUTH));
    CHECK(CertRemoveEnhancedKeyUsageIdentifier(c, szOID_PKIX_KP_SERVER_AUTH));
    el = sizeof eb;
    CHECKERR(CertGetEnhancedKeyUsage(c, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, (PCERT_ENHKEY_USAGE)eb, &el), CRYPT_E_NOT_FOUND);
    CHECK(CertSetEnhancedKeyUsage(c, NULL));
    el = 4;
    CHECKERR(CertGetEnhancedKeyUsage(c, 0, (PCERT_ENHKEY_USAGE)eb, &el), ERROR_MORE_DATA);
    CHECKERR(CertGetEnhancedKeyUsage(NULL, 0, (PCERT_ENHKEY_USAGE)eb, &el), ERROR_INVALID_PARAMETER);
    CHECKERR(CertAddEnhancedKeyUsageIdentifier(c, NULL), E_INVALIDARG);
    int nu; DWORD ol = 0;
    PCCERT_CONTEXT pair[2] = { c, inter };
    CHECK(CertGetValidUsages(2, pair, &nu, NULL, &ol) && nu == 2);
    PCCERT_CONTEXT onlyinter[1] = { inter };
    CHECK(CertGetValidUsages(1, onlyinter, &nu, NULL, &ol) && nu == -1);
    CertFreeCertificateContext(ev); CertFreeCertificateContext(inter); CertFreeCertificateContext(e);
    CertFreeCRLContext(crl);
    CertFreeCertificateContext(c);
}

static void test_memory_store(void)
{
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s != NULL);
    PCCERT_CONTEXT c = mk(fx_leaf_der, sizeof fx_leaf_der), in = NULL, in2 = NULL;
    /* adding copies: a new context in the store, the original untouched */
    CHECK(CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_NEW, &in) && in && in != c && in->hCertStore == s);
    CHECKERR(CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_NEW, NULL), CRYPT_E_EXISTS);
    CHECK(CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_USE_EXISTING, &in2) && in2 == in);
    CertFreeCertificateContext(in2);
    CHECK(count_certs(s) == 1);
    CHECK(CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_ALWAYS, NULL) && count_certs(s) == 2);
    /* Win11 26100: CERT_STORE_ADD_REPLACE_EXISTING replaces all matching copies in the store */
    CHECK(CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_REPLACE_EXISTING, NULL) && count_certs(s) == 1);
    CHECKERR(CertAddCertificateContextToStore(s, c, 0, NULL), E_INVALIDARG);
    CHECKERR(CertAddCertificateContextToStore(s, c, 8, NULL), E_INVALIDARG);
    CHECKERR(CertAddCertificateContextToStore(s, NULL, CERT_STORE_ADD_ALWAYS, NULL), E_INVALIDARG);
    /* USE_EXISTING merges the new context's properties into the existing one */
    CRYPT_DATA_BLOB fn = { 10, (BYTE *)L"Fred\0" };
    CHECK(CertSetCertificateContextProperty(c, CERT_FRIENDLY_NAME_PROP_ID, 0, &fn));
    PCCERT_CONTEXT e = NULL;
    CHECK(CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_USE_EXISTING, &e) && e);
    BYTE pb[64]; DWORD pl = sizeof pb;
    CHECK(e && CertGetCertificateContextProperty(e, CERT_FRIENDLY_NAME_PROP_ID, pb, &pl) && pl == 10 && !wcscmp((WCHAR *)pb, L"Fred"));
    CertFreeCertificateContext(e);
    /* NEWER: a certificate is not newer than itself */
    PCCERT_CONTEXT x = mk(fx_expired_der, sizeof fx_expired_der);
    CHECK(CertAddCertificateContextToStore(s, x, CERT_STORE_ADD_NEWER, NULL));   /* not there yet: added */
    CHECKERR(CertAddCertificateContextToStore(s, x, CERT_STORE_ADD_NEWER, NULL), CRYPT_E_EXISTS);
    /* encoded add */
    CHECK(CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_NEW, NULL));
    CHECKERR(CertAddEncodedCertificateToStore(s, 0, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_NEW, NULL), E_INVALIDARG);
    CHECKERR(CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, fx_root_der, 10, CERT_STORE_ADD_NEW, NULL), CRYPT_E_ASN1_EOD);
    /* NULL store: Windows allows creating a detached context (used by CEF/Chromium X509Certificate) */
    CHECK(CertAddEncodedCertificateToStore(NULL, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_NEW, NULL));
    PCCERT_CONTEXT detached = NULL;
    CHECK(CertAddEncodedCertificateToStore(NULL, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_USE_EXISTING, &detached) &&
          detached && detached->cbCertEncoded == sizeof fx_root_der && detached->hCertStore != NULL);
    if (detached) CertFreeCertificateContext(detached);
    detached = (PCCERT_CONTEXT)(ULONG_PTR)0xdead;
    CHECKERR(CertAddEncodedCertificateToStore(NULL, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, 0, &detached), E_INVALIDARG);
    CHECK(detached == NULL);
    detached = (PCCERT_CONTEXT)(ULONG_PTR)0xdead;
    CHECKERR(CertAddEncodedCertificateToStore(NULL, X509_ASN_ENCODING, fx_root_der, 10, CERT_STORE_ADD_USE_EXISTING, &detached), CRYPT_E_ASN1_EOD);
    CHECK(detached == NULL);
    /* invalid non-NULL store handle (wrong magic) still fails with E_INVALIDARG */
    CHECKERR(CertAddEncodedCertificateToStore((HCERTSTORE)c, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_NEW, &detached), E_INVALIDARG);
    CHECK(detached == NULL);
    /* NULL store for CertAddEncodedCRLToStore / CertAddCRLContextToStore */
    PCCRL_CONTEXT dcrl = NULL, dcrl2 = NULL;
    CHECK(CertAddEncodedCRLToStore(NULL, X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl, CERT_STORE_ADD_USE_EXISTING, &dcrl) &&
          dcrl && dcrl->cbCrlEncoded == sizeof fx_inter_crl && dcrl->hCertStore != NULL);
    CHECK(dcrl && CertAddCRLContextToStore(NULL, dcrl, CERT_STORE_ADD_USE_EXISTING, &dcrl2) &&
          dcrl2 && dcrl2 != dcrl && dcrl2->cbCrlEncoded == sizeof fx_inter_crl && dcrl2->hCertStore != NULL);
    if (dcrl2) CertFreeCRLContext(dcrl2);
    CHECKERR(CertAddCRLContextToStore(NULL, dcrl, 0, &dcrl2), E_INVALIDARG);
    CHECK(dcrl2 == NULL);
    CHECKERR(CertAddCertificateContextToStore(NULL, (PCCERT_CONTEXT)dcrl, CERT_STORE_ADD_USE_EXISTING, &detached), E_INVALIDARG);
    CHECK(detached == NULL);
    if (dcrl) CertFreeCRLContext(dcrl);
    CHECK(count_certs(s) == 3);
    /* enumeration survives deleting the previous context (CertEnum + delete loops) */
    PCCERT_CONTEXT it = NULL; int seen = 0;
    while ((it = CertEnumCertificatesInStore(s, it))) { seen++; if (seen == 2) CertDeleteCertificateFromStore(CertDuplicateCertificateContext(it)); }
    CHECK(seen == 3 && count_certs(s) == 2);
    CHECKERR(CertEnumCertificatesInStore(NULL, NULL), CRYPT_E_NOT_FOUND);
    HCERTSTORE empty = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECKERR(CertEnumCertificatesInStore(empty, NULL), CRYPT_E_NOT_FOUND);
    CertCloseStore(empty, 0);
    /* CRLs in the store */
    PCCRL_CONTEXT crl = NULL;
    CHECK(CertAddEncodedCRLToStore(s, X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl, CERT_STORE_ADD_NEW, &crl) && crl && crl->hCertStore == s);
    CHECKERR(CertAddEncodedCRLToStore(s, X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl, CERT_STORE_ADD_NEW, NULL), CRYPT_E_EXISTS);
    PCCRL_CONTEXT ec = CertEnumCRLsInStore(s, NULL);
    CHECK(ec && ec->cbCrlEncoded == sizeof fx_inter_crl);
    ec = CertDuplicateCRLContext(ec);
    CHECKERR(CertEnumCRLsInStore(s, ec), CRYPT_E_NOT_FOUND);
    PCCERT_CONTEXT inter = mk(fx_inter_der, sizeof fx_inter_der);
    PCCRL_CONTEXT f = CertFindCRLInStore(s, X509_ASN_ENCODING, CRL_FIND_ISSUED_BY_SIGNATURE_FLAG, CRL_FIND_ISSUED_BY, inter, NULL);
    CHECK(f != NULL); CertFreeCRLContext(f);
    PCCERT_CONTEXT root = mk(fx_root_der, sizeof fx_root_der);
    CHECKERR(CertFindCRLInStore(s, X509_ASN_ENCODING, 0, CRL_FIND_ISSUED_BY, root, NULL), CRYPT_E_NOT_FOUND);
    CHECKERR(CertFindCRLInStore(s, X509_ASN_ENCODING, 0, 9, NULL, NULL), E_INVALIDARG);
    DWORD flags = CERT_STORE_SIGNATURE_FLAG | CERT_STORE_TIME_VALIDITY_FLAG;
    f = CertGetCRLFromStore(s, inter, NULL, &flags);
    CHECK(f && flags == 0); CertFreeCRLContext(f);
    flags = 0x80;
    CHECKERR(CertGetCRLFromStore(s, inter, NULL, &flags), E_INVALIDARG);
    /* bug: CERT_STORE_BASE_CRL_FLAG / CERT_STORE_DELTA_CRL_FLAG were rejected with E_INVALIDARG */
    flags = CERT_STORE_BASE_CRL_FLAG;
    f = CertGetCRLFromStore(s, inter, NULL, &flags);
    CHECK(f && flags == CERT_STORE_BASE_CRL_FLAG); CertFreeCRLContext(f);
    flags = CERT_STORE_DELTA_CRL_FLAG;
    CHECK(CertGetCRLFromStore(s, inter, NULL, &flags) == NULL);   /* the fixture CRL is a base CRL */
    PCCERT_CONTEXT rev = mk(fx_rev_der, sizeof fx_rev_der);
    PCRL_ENTRY entry = (PCRL_ENTRY)1;
    CHECK(CertFindCertificateInCRL(rev, crl, 0, NULL, &entry) && entry && entry->cExtension == 1);
    CHECK(CertFindCertificateInCRL(c, crl, 0, NULL, &entry) && !entry);
    CHECKERR(CertFindCertificateInCRL(NULL, crl, 0, NULL, &entry), E_INVALIDARG);
    PCRL_INFO infos[1] = { crl->pCrlInfo };
    CHECK(!CertVerifyCRLRevocation(X509_ASN_ENCODING, rev->pCertInfo, 1, infos));
    CHECK(CertVerifyCRLRevocation(X509_ASN_ENCODING, c->pCertInfo, 1, infos));
    CHECK(CertIsValidCRLForCertificate(rev, crl, 0, NULL));
    CHECK(CertDeleteCRLFromStore(crl));
    CHECKERR(CertEnumCRLsInStore(s, NULL), CRYPT_E_NOT_FOUND);
    CHECKERR(CertDeleteCRLFromStore(NULL), E_INVALIDARG);
    /* close with outstanding contexts: CERT_CLOSE_STORE_CHECK_FLAG reports it, the context stays usable */
    CHECKERR(CertCloseStore(s, CERT_CLOSE_STORE_CHECK_FLAG), CRYPT_E_PENDING_CLOSE);
    CHECK(in->hCertStore == s && in->pCertInfo->dwVersion == CERT_V3);
    CertFreeCertificateContext(in);
    CHECK(CertCloseStore(NULL, 0));
    CertFreeCertificateContext(rev); CertFreeCertificateContext(root); CertFreeCertificateContext(inter);
    CertFreeCertificateContext(x); CertFreeCertificateContext(c);
}
static void test_links_and_collections(void)
{
    HCERTSTORE a = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL), b = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    PCCERT_CONTEXT c = mk(fx_leaf_der, sizeof fx_leaf_der), ina = NULL, link = NULL;
    CertAddCertificateContextToStore(a, c, CERT_STORE_ADD_NEW, &ina);
    /* a link shares the properties of what it points to */
    CHECK(CertAddCertificateLinkToStore(b, ina, CERT_STORE_ADD_NEW, &link) && link && link->hCertStore == b);
    CRYPT_DATA_BLOB v = { 3, (BYTE *)"abc" };
    CHECK(CertSetCertificateContextProperty(ina, CERT_FIRST_USER_PROP_ID, 0, &v));
    BYTE pb[16]; DWORD pl = sizeof pb;
    CHECK(link && CertGetCertificateContextProperty(link, CERT_FIRST_USER_PROP_ID, pb, &pl) && pl == 3 && memeq(pb, "abc", 3));
    CHECKERR(CertAddCertificateLinkToStore(b, ina, CERT_STORE_ADD_NEW, NULL), CRYPT_E_EXISTS);
    CHECKERR(CertAddCertificateLinkToStore(NULL, ina, CERT_STORE_ADD_NEW, NULL), E_INVALIDARG);
    CertFreeCertificateContext(link);
    /* collections: live view of the siblings, adds go to the first add-enabled one */
    HCERTSTORE coll = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    CHECK(CertAddStoreToCollection(coll, a, 0, 0) && CertAddStoreToCollection(coll, b, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 0));
    CHECK(count_certs(coll) == 2);
    CHECK(CertAddEncodedCertificateToStore(a, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_NEW, NULL) && count_certs(coll) == 3);   /* live */
    PCCERT_CONTEXT viac = NULL;
    CHECK(CertAddEncodedCertificateToStore(coll, X509_ASN_ENCODING, fx_inter_der, sizeof fx_inter_der, CERT_STORE_ADD_NEW, &viac) && count_certs(b) == 2);
    CertFreeCertificateContext(viac);
    PCCERT_CONTEXT first = CertEnumCertificatesInStore(coll, NULL);
    CHECK(first && first->hCertStore == coll);
    /* deleting through the collection deletes from the sibling */
    int before = count_certs(a);
    CHECK(CertDeleteCertificateFromStore(CertDuplicateCertificateContext(first)) && count_certs(a) == before - 1);
    CertFreeCertificateContext(first);
    HCERTSTORE ro = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    CertAddStoreToCollection(ro, a, 0, 0);
    CHECKERR(CertAddEncodedCertificateToStore(ro, X509_ASN_ENCODING, fx_ev_der, sizeof fx_ev_der, CERT_STORE_ADD_NEW, NULL), E_ACCESSDENIED);
    CertRemoveStoreFromCollection(coll, b);
    CHECK(count_certs(coll) == count_certs(a));
    CHECKERR(CertAddStoreToCollection(a, b, 0, 0), E_INVALIDARG);   /* not a collection */
    CHECKERR(CertAddStoreToCollection(NULL, b, 0, 0), E_INVALIDARG);
    CertCloseStore(ro, 0); CertCloseStore(coll, 0);
    CertFreeCertificateContext(ina); CertFreeCertificateContext(c);
    /* b's link holds a context of a: a stays open until b closes */
    CHECKERR(CertCloseStore(a, CERT_CLOSE_STORE_CHECK_FLAG), CRYPT_E_PENDING_CLOSE);
    CHECK(CertCloseStore(b, CERT_CLOSE_STORE_CHECK_FLAG));
}
static void test_properties(void)
{
    PCCERT_CONTEXT c = mk(fx_leaf_der, sizeof fx_leaf_der);
    BYTE h[64]; DWORD n = sizeof h;
    CHECK(CertEnumCertificateContextProperties(c, 0) == 0);   /* nothing stored yet */
    CHECK(CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, h, &n) && n == 20);
    BYTE want[20]; DWORD wl = 20;
    CHECK(CryptHashCertificate(0, CALG_SHA1, 0, fx_leaf_der, sizeof fx_leaf_der, want, &wl) && wl == 20 && memeq(h, want, 20));
    CHECK(CertEnumCertificateContextProperties(c, 0) == CERT_SHA1_HASH_PROP_ID);   /* computed hashes are cached */
    n = sizeof h; CHECK(CertGetCertificateContextProperty(c, CERT_MD5_HASH_PROP_ID, h, &n) && n == 16);
    n = sizeof h; CHECK(CertGetCertificateContextProperty(c, CERT_SHA256_HASH_PROP_ID, h, &n) && n == 32);
    n = sizeof h; CHECK(CertGetCertificateContextProperty(c, CERT_SIGNATURE_HASH_PROP_ID, h, &n) && n == 32);   /* SHA-256 signature */
    n = sizeof h; CHECK(CertGetCertificateContextProperty(c, CERT_KEY_IDENTIFIER_PROP_ID, h, &n) && n == 20);
    n = sizeof h; CHECK(CertGetCertificateContextProperty(c, CERT_SUBJECT_PUB_KEY_BIT_LENGTH_PROP_ID, h, &n) && n == 4 && *(DWORD *)h == 2048);
    n = 0; CHECK(CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, NULL, &n) && n == 20);
    n = 4; CHECKERR(CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, h, &n), ERROR_MORE_DATA);
    CHECK(n == 20);
    n = sizeof h;
    CHECKERR(CertGetCertificateContextProperty(c, CERT_FRIENDLY_NAME_PROP_ID, h, &n), CRYPT_E_NOT_FOUND);
    CHECKERR(CertGetCertificateContextProperty(c, 0, h, &n), CRYPT_E_NOT_FOUND);
    CHECKERR(CertGetCertificateContextProperty(c, CERT_CERT_PROP_ID, h, &n), CRYPT_E_NOT_FOUND);
    CHECKERR(CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, h, NULL), E_INVALIDARG);
    CRYPT_DATA_BLOB wb = { 20, want };
    CHECKERR(CertSetCertificateContextProperty(c, CERT_CERT_PROP_ID, 0, &wb), E_INVALIDARG);
    /* key provider info round trip (flattened and back) */
    WCHAR cont[] = L"titania-test", prov[] = L"Microsoft Enhanced RSA and AES Cryptographic Provider";
    BYTE pdata[2] = { 1, 2 };
    CRYPT_KEY_PROV_PARAM pp = { 7, pdata, 2, 0 };
    CRYPT_KEY_PROV_INFO kpi = { cont, prov, PROV_RSA_AES, 0, 1, &pp, AT_KEYEXCHANGE };
    CHECK(CertSetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, 0, &kpi));
    BYTE kb[512]; n = sizeof kb;
    CHECK(CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, kb, &n));
    CRYPT_KEY_PROV_INFO *k = (CRYPT_KEY_PROV_INFO *)kb;
    CHECK(!wcscmp(k->pwszContainerName, cont) && !wcscmp(k->pwszProvName, prov) && k->dwProvType == PROV_RSA_AES && k->dwKeySpec == AT_KEYEXCHANGE &&
          k->cProvParam == 1 && k->rgProvParam[0].dwParam == 7 && k->rgProvParam[0].cbData == 2 && memeq(k->rgProvParam[0].pbData, pdata, 2));
    DWORD spec = 0; n = sizeof spec;
    CHECK(CertGetCertificateContextProperty(c, CERT_KEY_SPEC_PROP_ID, &spec, &n) && spec == AT_KEYEXCHANGE);   /* from the provider info */
    /* key context: cbSize must be right */
    CERT_KEY_CONTEXT kc = { sizeof kc, { 0x1234 }, AT_SIGNATURE };
    CHECK(CertSetCertificateContextProperty(c, CERT_KEY_CONTEXT_PROP_ID, CERT_STORE_NO_CRYPT_RELEASE_FLAG, &kc));
    HCRYPTPROV hp = 0; n = sizeof hp;
    CHECK(CertGetCertificateContextProperty(c, CERT_KEY_PROV_HANDLE_PROP_ID, &hp, &n) && hp == 0x1234 && n == sizeof(HCRYPTPROV));
    n = sizeof spec;
    CHECK(CertGetCertificateContextProperty(c, CERT_KEY_SPEC_PROP_ID, &spec, &n) && spec == AT_SIGNATURE);
    kc.cbSize = 4;
    CHECKERR(CertSetCertificateContextProperty(c, CERT_KEY_CONTEXT_PROP_ID, 0, &kc), E_INVALIDARG);
    CHECK(CertSetCertificateContextProperty(c, CERT_KEY_CONTEXT_PROP_ID, 0, NULL));
    n = sizeof hp; CHECKERR(CertGetCertificateContextProperty(c, CERT_KEY_PROV_HANDLE_PROP_ID, &hp, &n), CRYPT_E_NOT_FOUND);
    /* enumeration lists the stored ids (LIFO on Windows, no duplicates); deleting removes them */
    DWORD id = 0, count = 0, seen[32] = { 0 };
    while ((id = CertEnumCertificateContextProperties(c, id))) {
        for (DWORD j = 0; j < count && j < 32; j++) CHECK(seen[j] != id);
        if (count < 32) seen[count] = id;
        count++;
    }
    CHECK(count >= 5);
    CHECK(CertSetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL));
    n = sizeof kb; CHECKERR(CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, kb, &n), CRYPT_E_NOT_FOUND);
    FILETIME ft = { 1, 2 };
    CHECK(CertSetCertificateContextProperty(c, CERT_DATE_STAMP_PROP_ID, 0, &ft));
    FILETIME ft2; n = sizeof ft2;
    CHECK(CertGetCertificateContextProperty(c, CERT_DATE_STAMP_PROP_ID, &ft2, &n) && n == sizeof ft2 && !memcmp(&ft, &ft2, sizeof ft));
    CRYPT_DATA_BLOB badb = { 4, NULL };
    CHECKERR(CertSetCertificateContextProperty(c, CERT_FIRST_USER_PROP_ID, 0, &badb), E_INVALIDARG);
    CHECKERR(CertSetCertificateContextProperty(NULL, CERT_FIRST_USER_PROP_ID, 0, NULL), E_INVALIDARG);
    /* access state: a context outside a persisted store */
    DWORD acc = 99; n = sizeof acc;
    CHECK(CertGetCertificateContextProperty(c, CERT_ACCESS_STATE_PROP_ID, &acc, &n) && acc == 0);
    CertFreeCertificateContext(c);
}
static void test_serialization(void)
{
    PCCERT_CONTEXT c = mk(fx_leaf_der, sizeof fx_leaf_der);
    CRYPT_DATA_BLOB fn = { 10, (BYTE *)L"Fred\0" };
    CertSetCertificateContextProperty(c, CERT_FRIENDLY_NAME_PROP_ID, 0, &fn);
    BYTE buf[4096]; DWORD n = sizeof buf;
    CHECK(CertSerializeCertificateStoreElement(c, 0, buf, &n) && n == 12 + 10 + 12 + sizeof fx_leaf_der);
    CHECK(*(DWORD *)buf == CERT_FRIENDLY_NAME_PROP_ID && *(DWORD *)(buf + 4) == 1 && *(DWORD *)(buf + 8) == 10);
    DWORD n2 = 10;
    CHECKERR(CertSerializeCertificateStoreElement(c, 0, buf + 2048, &n2), ERROR_MORE_DATA);
    CHECK(n2 == n);
    PCCERT_CONTEXT back = NULL; DWORD type = 0;
    CHECK(CertAddSerializedElementToStore(NULL, buf, n, CERT_STORE_ADD_NEW, 0, CERT_STORE_ALL_CONTEXT_FLAG, &type, (const void **)&back) && back && type == CERT_STORE_CERTIFICATE_CONTEXT);
    BYTE pb[32]; DWORD pl = sizeof pb;
    CHECK(back && CertGetCertificateContextProperty(back, CERT_FRIENDLY_NAME_PROP_ID, pb, &pl) && !wcscmp((WCHAR *)pb, L"Fred"));
    CertFreeCertificateContext(back);
    CHECKERR(CertAddSerializedElementToStore(NULL, buf, n, CERT_STORE_ADD_NEW, 0, CERT_STORE_CRL_CONTEXT_FLAG, &type, NULL), E_INVALIDARG);   /* not a CRL */
    CHECKERR(CertAddSerializedElementToStore(NULL, buf, 8, CERT_STORE_ADD_NEW, 0, CERT_STORE_ALL_CONTEXT_FLAG, &type, NULL), CRYPT_E_FILE_ERROR);
    CHECKERR(CertAddSerializedElementToStore(NULL, NULL, 0, CERT_STORE_ADD_NEW, 0, CERT_STORE_ALL_CONTEXT_FLAG, &type, NULL), ERROR_END_OF_MEDIA);
    /* a serialized CERT_KEY_PROV_INFO_PROP_ID with a parameter pointing outside it (bug: data + cb wrapped
     * at 32 bits and the property read far out of bounds) */
    {
        static BYTE el[128 + sizeof fx_leaf_der];
        DWORD kpi[7 + 4] = { 0, 0, 1, 0, 1, 28, 1, 5, 0xFFFFFFF0u, 0x20, 0 };   /* container, prov, type, flags, nparam, params, keyspec; param */
        DWORD *h = (DWORD *)el; DWORD o = 0;
        h[0] = CERT_KEY_PROV_INFO_PROP_ID; h[1] = 1; h[2] = sizeof kpi; o = 12; memcpy(el + o, kpi, sizeof kpi); o += sizeof kpi;
        h = (DWORD *)(el + o); h[0] = 32 /* CERT_CERT_PROP_ID */; h[1] = 1; h[2] = sizeof fx_leaf_der; o += 12; memcpy(el + o, fx_leaf_der, sizeof fx_leaf_der); o += sizeof fx_leaf_der;
        back = NULL;
        CHECK(CertAddSerializedElementToStore(NULL, el, o, CERT_STORE_ADD_NEW, 0, CERT_STORE_ALL_CONTEXT_FLAG, &type, (const void **)&back) && back);
        BYTE kb[256]; DWORD kl = sizeof kb;
        CHECK(back && CertGetCertificateContextProperty(back, CERT_KEY_PROV_INFO_PROP_ID, kb, &kl) &&
              ((CRYPT_KEY_PROV_INFO *)kb)->cProvParam == 1 && ((CRYPT_KEY_PROV_INFO *)kb)->rgProvParam[0].pbData == NULL);
        CertFreeCertificateContext(back);
        kpi[4] = 0x40000000;   /* far more parameters than it holds */
        memcpy(el + 12, kpi, sizeof kpi);
        back = NULL; kl = sizeof kb;
        CHECK(CertAddSerializedElementToStore(NULL, el, o, CERT_STORE_ADD_NEW, 0, CERT_STORE_ALL_CONTEXT_FLAG, &type, (const void **)&back) && back &&
              CertGetCertificateContextProperty(back, CERT_KEY_PROV_INFO_PROP_ID, kb, &kl) && ((CRYPT_KEY_PROV_INFO *)kb)->cProvParam == 1);
        if (back) CertFreeCertificateContext(back);
    }
    /* bug: a signedData ContentInfo without its (optional) content crashed the PKCS#7 store */
    static const BYTE no_content[] = { 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 };
    CRYPT_DATA_BLOB nc = { sizeof no_content, (BYTE *)no_content };
    CHECKERR(CertOpenStore(CERT_STORE_PROV_PKCS7, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, &nc), CRYPT_E_ASN1_EOD);
    /* stores as serialized blobs and PKCS#7 */
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_NEW, NULL);
    CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, fx_inter_der, sizeof fx_inter_der, CERT_STORE_ADD_NEW, NULL);
    CertAddEncodedCRLToStore(s, X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl, CERT_STORE_ADD_NEW, NULL);
    CRYPT_DATA_BLOB blob = { 0, NULL };
    CHECK(CertSaveStore(s, 0, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &blob, 0) && blob.cbData > 8);
    blob.pbData = malloc(blob.cbData);
    CHECK(CertSaveStore(s, 0, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &blob, 0) && memeq(blob.pbData, "\0\0\0\0CERT", 8));
    HCERTSTORE s2 = CertOpenStore(CERT_STORE_PROV_SERIALIZED, 0, 0, 0, &blob);
    PCCRL_CONTEXT cr2 = s2 ? CertEnumCRLsInStore(s2, NULL) : NULL;
    CHECK(s2 && count_certs(s2) == 2 && cr2);
    CertFreeCRLContext(cr2);
    PCCERT_CONTEXT f = CertFindCertificateInStore(s2, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, c, NULL);
    pl = sizeof pb;
    CHECK(f && CertGetCertificateContextProperty(f, CERT_FRIENDLY_NAME_PROP_ID, pb, &pl));   /* properties survive */
    CertFreeCertificateContext(f);
    CertCloseStore(s2, 0);
    DWORD full = blob.cbData; blob.cbData = 4;
    CHECKERR(CertSaveStore(s, 0, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &blob, 0), ERROR_MORE_DATA);
    CHECK(blob.cbData == full);
    free(blob.pbData);
    CRYPT_DATA_BLOB junk = { 5, (BYTE *)"junk!" };
    CHECKERR(CertOpenStore(CERT_STORE_PROV_SERIALIZED, 0, 0, 0, &junk), ERROR_INVALID_DATA);
    CRYPT_DATA_BLOB p7 = { 0, NULL };
    CHECK(CertSaveStore(s, PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, CERT_STORE_SAVE_AS_PKCS7, CERT_STORE_SAVE_TO_MEMORY, &p7, 0) && p7.cbData);
    p7.pbData = malloc(p7.cbData);
    CHECK(CertSaveStore(s, PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, CERT_STORE_SAVE_AS_PKCS7, CERT_STORE_SAVE_TO_MEMORY, &p7, 0));
    HCERTSTORE s3 = CertOpenStore(CERT_STORE_PROV_PKCS7, PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, 0, &p7);
    PCCRL_CONTEXT cr3 = s3 ? CertEnumCRLsInStore(s3, NULL) : NULL;
    CHECK(s3 && count_certs(s3) == 2 && cr3);
    CertFreeCRLContext(cr3);
    CertCloseStore(s3, 0);
    CHECKERR(CertSaveStore(s, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_PKCS7, CERT_STORE_SAVE_TO_MEMORY, &p7, 0), E_INVALIDARG);   /* PKCS#7 needs PKCS_7_ASN_ENCODING */
    free(p7.pbData);
    CHECKERR(CertOpenStore(CERT_STORE_PROV_PKCS7, PKCS_7_ASN_ENCODING, 0, 0, &junk), CRYPT_E_ASN1_BADTAG);
    CHECKERR(CertSaveStore(s, 0, 9, CERT_STORE_SAVE_TO_MEMORY, &blob, 0), E_INVALIDARG);
    CHECKERR(CertSaveStore(s, 0, CERT_STORE_SAVE_AS_STORE, 9, &blob, 0), E_INVALIDARG);
    CHECKERR(CertSaveStore(NULL, 0, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &blob, 0), E_INVALIDARG);
    /* file stores: commit on close, reopen, open-existing on a missing file */
    char path[MAX_PATH]; GetTempPathA(MAX_PATH, path); strcat(path, "tt_crypt32_test.sst");
    DeleteFileA(path);
    CHECKERR(CertOpenStore(CERT_STORE_PROV_FILENAME_A, 0, 0, CERT_STORE_OPEN_EXISTING_FLAG, path), ERROR_FILE_NOT_FOUND);
    HCERTSTORE fs = CertOpenStore(CERT_STORE_PROV_FILENAME_A, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, path);
    CHECK(fs && count_certs(fs) == 0);
    CertAddEncodedCertificateToStore(fs, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_NEW, NULL);
    CHECK(CertCloseStore(fs, 0));
    fs = CertOpenStore(CERT_STORE_PROV_FILENAME_A, 0, 0, CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, path);
    CHECK(fs && count_certs(fs) == 1);
    CHECKERR(CertAddEncodedCertificateToStore(fs, X509_ASN_ENCODING, fx_inter_der, sizeof fx_inter_der, CERT_STORE_ADD_NEW, NULL), E_ACCESSDENIED);
    CHECKERR(CertControlStore(fs, 0, CERT_STORE_CTRL_COMMIT, NULL), ERROR_CALL_NOT_IMPLEMENTED);
    PCCERT_CONTEXT fc = CertEnumCertificatesInStore(fs, NULL);
    CRYPT_DATA_BLOB ffn = { 4, (BYTE *)L"F" };
    CHECK(fc != NULL);
    if (fc) {   /* a read-only file store refuses persisted properties (CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG: the context only) */
        CHECKERR(CertSetCertificateContextProperty(fc, CERT_FRIENDLY_NAME_PROP_ID, 0, &ffn), E_ACCESSDENIED);
        CHECK(CertSetCertificateContextProperty(fc, CERT_FRIENDLY_NAME_PROP_ID, CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG, &ffn));
        CertFreeCertificateContext(fc);
    }
    CertCloseStore(fs, 0);
    CHECKERR(CertOpenStore(CERT_STORE_PROV_FILENAME_A, 0, 0, CERT_STORE_CREATE_NEW_FLAG, path), ERROR_FILE_EXISTS);
    CHECKERR(CertOpenStore(CERT_STORE_PROV_FILENAME_A, 0, 0, CERT_STORE_READONLY_FLAG | CERT_FILE_STORE_COMMIT_ENABLE_FLAG, path), E_INVALIDARG);
    /* a file store on a handle */
    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    HCERTSTORE hs = CertOpenStore(CERT_STORE_PROV_FILE, 0, 0, 0, hf);
    CHECK(hs && count_certs(hs) == 1);
    CertCloseStore(hs, 0); CloseHandle(hf);
    CHECKERR(CertOpenStore(CERT_STORE_PROV_FILE, 0, 0, 0, NULL), ERROR_INVALID_HANDLE);
    /* bug: the provider name "File" (sz_CERT_STORE_PROV_FILENAME_W) took the file name as a handle */
    WCHAR wpath[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, MAX_PATH);
    hs = CertOpenStore(sz_CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_STORE_READONLY_FLAG, wpath);
    CHECK(hs && count_certs(hs) == 1);
    CertCloseStore(hs, 0);
    SetLastError(0xdeadbeef);
    CHECK(!CertOpenStore(CERT_STORE_PROV_FILENAME_A, 0, 0, CERT_STORE_DELETE_FLAG, path) && GetLastError() == 0 && GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES);
    /* a single DER certificate as a file */
    hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w;
    WriteFile(hf, fx_leaf_der, sizeof fx_leaf_der, &w, NULL); CloseHandle(hf);
    fs = CertOpenStore(CERT_STORE_PROV_FILENAME_A, 0, 0, CERT_STORE_READONLY_FLAG, path);
    CHECK(fs && count_certs(fs) == 1);
    CertCloseStore(fs, 0);
    DeleteFileA(path);
    CertCloseStore(s, 0);
    CertFreeCertificateContext(c);
    /* unknown providers */
    CHECKERR(CertOpenStore((LPCSTR)99, 0, 0, 0, NULL), ERROR_FILE_NOT_FOUND);
    CHECKERR(CertOpenStore("NoSuchProvider", 0, 0, 0, NULL), ERROR_FILE_NOT_FOUND);
    HCERTSTORE byname = CertOpenStore("Memory", 0, 0, 0, NULL);
    CHECK(byname != NULL); CertCloseStore(byname, 0);
}
/* CurrentUser\My's certificate files (%APPDATA%\Microsoft\SystemCertificates\My\Certificates\<SHA-1>) */
static HANDLE my_cert_file(const BYTE *der, DWORD n)
{
    PCCERT_CONTEXT c = mk(der, n);
    BYTE h[20]; DWORD hl = sizeof h;
    WCHAR path[MAX_PATH]; DWORD at = c ? GetEnvironmentVariableW(L"APPDATA", path, MAX_PATH) : 0;
    if (!c || !CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, h, &hl) || !at || at > MAX_PATH - 100) { if (c) CertFreeCertificateContext(c); return INVALID_HANDLE_VALUE; }
    CertFreeCertificateContext(c);
    at += swprintf(path + at, MAX_PATH - at, L"\\Microsoft\\SystemCertificates\\My\\Certificates\\");
    for (DWORD i = 0; i < 20; i++) at += swprintf(path + at, MAX_PATH - at, L"%02X", h[i]);
    return CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
}
static void test_system_and_registry_stores(void)
{
    /* system stores persist: a certificate added to MY is there after reopening (as a file, as on Windows) */
    HCERTSTORE my = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"My");
    CHECK(my != NULL);
    PCCERT_CONTEXT added = NULL;
    CHECK(CertAddEncodedCertificateToStore(my, X509_ASN_ENCODING, fx_code_der, sizeof fx_code_der, CERT_STORE_ADD_REPLACE_EXISTING, &added) && added);
    CRYPT_DATA_BLOB fn = { 10, (BYTE *)L"Code\0" };
    CHECK(CertSetCertificateContextProperty(added, CERT_FRIENDLY_NAME_PROP_ID, 0, &fn));
    DWORD acc = 0, n = sizeof acc;
    CHECK(CertGetCertificateContextProperty(added, CERT_ACCESS_STATE_PROP_ID, &acc, &n) && (acc & CERT_ACCESS_STATE_WRITE_PERSIST_FLAG) && (acc & CERT_ACCESS_STATE_SYSTEM_STORE_FLAG));
    CertFreeCertificateContext(added);
    CertCloseStore(my, 0);
    HANDLE mf = my_cert_file(fx_code_der, sizeof fx_code_der);
    CHECK(mf != INVALID_HANDLE_VALUE);
    if (mf != INVALID_HANDLE_VALUE) CloseHandle(mf);
    my = CertOpenSystemStoreA(0, "MY");
    PCCERT_CONTEXT again = CertFindCertificateInStore(my, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_A, "code.example.test", NULL);
    BYTE pb[32]; DWORD pl = sizeof pb;
    CHECK(again && CertGetCertificateContextProperty(again, CERT_FRIENDLY_NAME_PROP_ID, pb, &pl) && !wcscmp((WCHAR *)pb, L"Code"));
    /* bug: a system store opened read-only deleted through its shared writable physical store */
    HCERTSTORE ro = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG, L"MY");
    PCCERT_CONTEXT viaro = ro ? CertFindCertificateInStore(ro, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_A, "code.example.test", NULL) : NULL;
    CHECK(viaro != NULL);
    /* Delete frees the context it is given even when it fails: a duplicate, viaro is used below (bug in this
     * test: it used the freed context, which passed only while the freed context's magic stayed set) */
    if (viaro) CHECKERR(CertDeleteCertificateFromStore(CertDuplicateCertificateContext(viaro)), E_ACCESSDENIED);
    /* bug: properties set through a read-only system store were written to the registry. Windows' provider
     * refuses (the context keeps its old value) unless CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG asks for the
     * context alone; key handles are never persisted */
    CRYPT_DATA_BLOB fn2 = { 8, (BYTE *)L"New" };
    if (viaro) {
        CHECKERR(CertSetCertificateContextProperty(viaro, CERT_FRIENDLY_NAME_PROP_ID, 0, &fn2), E_ACCESSDENIED);
        pl = sizeof pb;
        CHECK(CertGetCertificateContextProperty(viaro, CERT_FRIENDLY_NAME_PROP_ID, pb, &pl) && !wcscmp((WCHAR *)pb, L"Code"));
        CHECKERR(CertSetCertificateContextProperty(viaro, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL), E_ACCESSDENIED);   /* removing it too */
        CHECKERR(CertSetCertificateContextProperty(viaro, CERT_DESCRIPTION_PROP_ID, 0, &fn2), E_ACCESSDENIED);
        CERT_KEY_CONTEXT kc = { sizeof kc, 0, AT_KEYEXCHANGE };
        CHECK(CertSetCertificateContextProperty(viaro, CERT_KEY_CONTEXT_PROP_ID, 0, &kc));
        CHECK(CertSetCertificateContextProperty(viaro, CERT_KEY_CONTEXT_PROP_ID, 0, NULL));
        CHECK(CertSetCertificateContextProperty(viaro, CERT_FRIENDLY_NAME_PROP_ID, CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG, &fn2));
        pl = sizeof pb;
        CHECK(CertGetCertificateContextProperty(viaro, CERT_FRIENDLY_NAME_PROP_ID, pb, &pl) && !wcscmp((WCHAR *)pb, L"New"));
        CRYPT_DATA_BLOB d2 = { 8, (BYTE *)L"Dsc" };
        CHECK(CertSetCertificateContextProperty(viaro, CERT_DESCRIPTION_PROP_ID, CERT_SET_PROPERTY_IGNORE_PERSIST_ERROR_FLAG, &d2));   /* refused write, ignored */
        pl = sizeof pb;
        CHECK(CertGetCertificateContextProperty(viaro, CERT_DESCRIPTION_PROP_ID, pb, &pl) && !wcscmp((WCHAR *)pb, L"Dsc"));
        CertFreeCertificateContext(viaro);
    }
    CertCloseStore(ro, 0);
    /* what the file has (read afresh; opens of a system store share one cache) */
    HCERTSTORE ro2 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    PCCERT_CONTEXT viaro2 = NULL;
    BYTE el[4096]; DWORD ell = 0;
    mf = my_cert_file(fx_code_der, sizeof fx_code_der);
    if (mf != INVALID_HANDLE_VALUE) { ReadFile(mf, el, sizeof el, &ell, NULL); CloseHandle(mf); }
    CHECK(ell && CertAddSerializedElementToStore(ro2, el, ell, CERT_STORE_ADD_ALWAYS, 0, CERT_STORE_CERTIFICATE_CONTEXT_FLAG, NULL, (const void **)&viaro2));
    pl = sizeof pb;
    CHECK(viaro2 && CertGetCertificateContextProperty(viaro2, CERT_FRIENDLY_NAME_PROP_ID, pb, &pl) && !wcscmp((WCHAR *)pb, L"Code"));   /* not persisted */
    pl = sizeof pb;
    CHECKERR(CertGetCertificateContextProperty(viaro2, CERT_DESCRIPTION_PROP_ID, pb, &pl), CRYPT_E_NOT_FOUND);
    if (viaro2) CertFreeCertificateContext(viaro2);
    CertCloseStore(ro2, 0);
    /* bug: CERT_SYSTEM_STORE_RELOCATE_FLAG (0x80000000) went unnoticed and its para was read as the name */
    CERT_SYSTEM_STORE_RELOCATE_PARA rp = { { HKEY_CURRENT_USER }, { L"MY" } };
    CHECKERR(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_SYSTEM_STORE_RELOCATE_FLAG, &rp), ERROR_FILE_NOT_FOUND);
    CHECKERR(CertOpenStore(CERT_STORE_PROV_PHYSICAL_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_SYSTEM_STORE_RELOCATE_FLAG, &rp), E_INVALIDARG);
    CHECK(again && CertDeleteCertificateFromStore(again));
    CHECKERR(CertFindCertificateInStore(my, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_A, "code.example.test", NULL), CRYPT_E_NOT_FOUND);
    CertCloseStore(my, 0);
    my = CertOpenSystemStoreW(0, L"MY");
    CHECKERR(CertFindCertificateInStore(my, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_A, "code.example.test", NULL), CRYPT_E_NOT_FOUND);   /* the delete persisted */
    CertCloseStore(my, 0);
    /* two opens of a system store see each other's changes (one registry store behind both) */
    HCERTSTORE h1 = CertOpenSystemStoreW(0, L"CA"), h2 = CertOpenSystemStoreW(0, L"CA");
    PCCERT_CONTEXT viah1 = NULL;
    CHECK(CertAddEncodedCertificateToStore(h1, X509_ASN_ENCODING, fx_inter_der, sizeof fx_inter_der, CERT_STORE_ADD_REPLACE_EXISTING, &viah1));
    PCCERT_CONTEXT seen = CertFindCertificateInStore(h2, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, viah1, NULL);
    CHECK(seen != NULL);
    CHECK(seen && CertDeleteCertificateFromStore(seen));
    CHECKERR(CertFindCertificateInStore(h1, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, viah1, NULL), CRYPT_E_NOT_FOUND);
    CertFreeCertificateContext(viah1);
    CertCloseStore(h1, 0); CertCloseStore(h2, 0);
    /* ROOT has the host's CAs, read only */
    HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, "Root");
    CHECK(root && count_certs(root) > 0);
    CHECKERR(CertAddEncodedCertificateToStore(root, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_NEW, NULL), E_ACCESSDENIED);
    CertCloseStore(root, 0);
    /* unknown names: created unless CERT_STORE_OPEN_EXISTING_FLAG */
    CHECKERR(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG, L"TitaniaNoSuchStore"), ERROR_FILE_NOT_FOUND);
    HCERTSTORE mine = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"TitaniaTestStore");
    CHECK(mine != NULL); CertCloseStore(mine, 0);
    SetLastError(0xdeadbeef);
    CHECK(!CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_DELETE_FLAG, L"TitaniaTestStore") && GetLastError() == 0);
    CHECKERR(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG, L"TitaniaTestStore"), ERROR_FILE_NOT_FOUND);
    CHECKERR(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, NULL), ERROR_FILE_NOT_FOUND);
    CHECKERR(CertOpenSystemStoreW(0, NULL), E_INVALIDARG);
    CHECKERR(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, 3 << 16, L"MY"), ERROR_FILE_NOT_FOUND);   /* no such location */
    /* a registry store on our own key */
    HKEY rk;
    RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest\\CertStore", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &rk, NULL);
    HCERTSTORE rs = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, rk);
    CHECK(rs && CertAddEncodedCertificateToStore(rs, X509_ASN_ENCODING, fx_inter_der, sizeof fx_inter_der, CERT_STORE_ADD_NEW, NULL));
    CertCloseStore(rs, 0);
    rs = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, rk);
    CHECK(rs && count_certs(rs) == 1);
    CertCloseStore(rs, 0);
    /* a registry store opened read-only refuses persisted properties too; a writable one keeps them */
    rs = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, CERT_STORE_READONLY_FLAG, rk);
    PCCERT_CONTEXT rc = rs ? CertEnumCertificatesInStore(rs, NULL) : NULL;
    CRYPT_DATA_BLOB rfn = { 6, (BYTE *)L"RO" };
    CHECK(rc != NULL);
    if (rc) { CHECKERR(CertSetCertificateContextProperty(rc, CERT_FRIENDLY_NAME_PROP_ID, 0, &rfn), E_ACCESSDENIED); CertFreeCertificateContext(rc); }
    CertCloseStore(rs, 0);
    rs = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, rk);
    rc = rs ? CertEnumCertificatesInStore(rs, NULL) : NULL;
    CHECK(rc && CertSetCertificateContextProperty(rc, CERT_FRIENDLY_NAME_PROP_ID, 0, &rfn));
    CRYPT_DATA_BLOB rds = { 6, (BYTE *)L"In" };   /* writable store, CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG: the context only */
    CHECK(rc && CertSetCertificateContextProperty(rc, CERT_DESCRIPTION_PROP_ID, CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG, &rds));
    if (rc) CertFreeCertificateContext(rc);
    CertCloseStore(rs, 0);
    rs = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, CERT_STORE_READONLY_FLAG, rk);
    rc = rs ? CertEnumCertificatesInStore(rs, NULL) : NULL;
    BYTE rb[16]; DWORD rbl = sizeof rb;
    CHECK(rc && CertGetCertificateContextProperty(rc, CERT_FRIENDLY_NAME_PROP_ID, rb, &rbl) && !wcscmp((WCHAR *)rb, L"RO"));
    rbl = sizeof rb;
    CHECKERR(CertGetCertificateContextProperty(rc, CERT_DESCRIPTION_PROP_ID, rb, &rbl), CRYPT_E_NOT_FOUND);   /* bug: the flag value was wrong, it persisted */
    if (rc) CertFreeCertificateContext(rc);
    CertCloseStore(rs, 0);
    /* a memory store ignores CERT_STORE_READONLY_FLAG (as Windows) */
    HCERTSTORE mro = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_READONLY_FLAG, NULL);
    PCCERT_CONTEXT mc = NULL;
    CHECK(mro && CertAddEncodedCertificateToStore(mro, X509_ASN_ENCODING, fx_inter_der, sizeof fx_inter_der, CERT_STORE_ADD_NEW, &mc));
    CHECK(mc && CertSetCertificateContextProperty(mc, CERT_FRIENDLY_NAME_PROP_ID, 0, &rfn));
    if (mc) CertFreeCertificateContext(mc);
    CertCloseStore(mro, 0);
    CHECK(!CertOpenStore(CERT_STORE_PROV_REG, 0, 0, CERT_STORE_DELETE_FLAG, rk));
    rs = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, rk);
    CHECK(rs && count_certs(rs) == 0);
    CertCloseStore(rs, 0);
    RegCloseKey(rk);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTest");
    CHECKERR(CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, NULL), ERROR_INVALID_HANDLE);
    /* store properties */
    HCERTSTORE m = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CRYPT_DATA_BLOB nm = { 8, (BYTE *)L"Nam" };
    CHECK(CertSetStoreProperty(m, CERT_STORE_LOCALIZED_NAME_PROP_ID, 0, &nm));
    BYTE sb[16]; DWORD sl = sizeof sb;
    CHECK(CertGetStoreProperty(m, CERT_STORE_LOCALIZED_NAME_PROP_ID, sb, &sl) && sl == 8);
    sl = sizeof sb;
    CHECKERR(CertGetStoreProperty(m, 0x5555, sb, &sl), CRYPT_E_NOT_FOUND);
    CHECKERR(CertControlStore(m, 0, 77, NULL), ERROR_CALL_NOT_IMPLEMENTED);
    CHECKERR(CertControlStore(NULL, 0, CERT_STORE_CTRL_RESYNC, NULL), ERROR_INVALID_HANDLE);
    CertCloseStore(m, 0);
}
static BOOL WINAPI enum_cb(const void *name, DWORD flags, PCERT_SYSTEM_STORE_INFO info, void *res, void *arg) { (void)name; (void)flags; (void)info; (void)res; (*(int *)arg)++; return TRUE; }
/* a DER element with a definite length at o; its size */
static DWORD der_tlv(BYTE *o, BYTE tag, const BYTE *v, DWORD n)
{
    DWORD h = 0;
    o[h++] = tag;
    if (n < 0x80) o[h++] = (BYTE)n;
    else if (n < 0x100) { o[h++] = 0x81; o[h++] = (BYTE)n; }
    else { o[h++] = 0x82; o[h++] = (BYTE)(n >> 8); o[h++] = (BYTE)n; }
    memmove(o + h, v, n);
    return h + n;
}
/* CertFindCTLInStore(CTL_FIND_SUBJECT): a CTL listing leaf's SHA-1 in an unsigned SignedData */
static void test_ctl_find(PCCERT_CONTEXT leaf, PCCERT_CONTEXT inter)
{
    BYTE hash[20]; DWORD hn = sizeof hash;
    CHECK(CertGetCertificateContextProperty(leaf, CERT_SHA1_HASH_PROP_ID, hash, &hn));
    LPSTR usage = (LPSTR)szOID_PKIX_KP_SERVER_AUTH;
    CTL_ENTRY ent = { { sizeof hash, hash }, 0, NULL };
    CTL_INFO ci; memset(&ci, 0, sizeof ci);
    ci.dwVersion = CTL_V1; ci.SubjectUsage.cUsageIdentifier = 1; ci.SubjectUsage.rgpszUsageIdentifier = &usage;
    SYSTEMTIME st = { 2024, 1, 1, 1 }; SystemTimeToFileTime(&st, &ci.ThisUpdate);
    ci.SubjectAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1; ci.cCTLEntry = 1; ci.rgCTLEntry = &ent;
    BYTE ctl[512], a[700], b[700]; DWORD cl = sizeof ctl;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, PKCS_CTL, &ci, 0, NULL, ctl, &cl));
    static const BYTE ctl_oid[] = { 0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x01 };   /* 1.3.6.1.4.1.311.10.1 */
    static const BYTE sd_oid[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 };    /* signedData */
    DWORD n = der_tlv(a, 0xA0, ctl, cl);                    /* [0] CTL */
    memcpy(b, ctl_oid, sizeof ctl_oid); memcpy(b + sizeof ctl_oid, a, n);
    n = der_tlv(a, 0x30, b, sizeof ctl_oid + n);            /* encapContentInfo */
    static const BYTE ver_algs[] = { 0x02, 0x01, 0x01, 0x31, 0x00 };
    memcpy(b, ver_algs, sizeof ver_algs); memcpy(b + sizeof ver_algs, a, n); n += sizeof ver_algs;
    b[n++] = 0x31; b[n++] = 0x00;                           /* no signers */
    n = der_tlv(a, 0x30, b, n);                             /* SignedData */
    n = der_tlv(b, 0xA0, a, n);
    memcpy(a, sd_oid, sizeof sd_oid); memcpy(a + sizeof sd_oid, b, n);
    n = der_tlv(b, 0x30, a, sizeof sd_oid + n);             /* ContentInfo */
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(CertAddEncodedCTLToStore(s, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, b, n, CERT_STORE_ADD_ALWAYS, NULL));
    /* NULL store for CertAddEncodedCTLToStore / CertAddCTLContextToStore */
    PCCTL_CONTEXT dctl = NULL, dctl2 = NULL;
    CHECK(CertAddEncodedCTLToStore(NULL, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, b, n, CERT_STORE_ADD_USE_EXISTING, &dctl) &&
          dctl && dctl->pCtlInfo && dctl->pCtlInfo->cCTLEntry == 1 && dctl->hCertStore != NULL);
    CHECK(dctl && CertAddCTLContextToStore(NULL, dctl, CERT_STORE_ADD_USE_EXISTING, &dctl2) &&
          dctl2 && dctl2 != dctl && dctl2->pCtlInfo && dctl2->pCtlInfo->cCTLEntry == 1 && dctl2->hCertStore != NULL);
    if (dctl2) CertFreeCTLContext(dctl2);
    CHECKERR(CertAddCTLContextToStore(NULL, dctl, 0, &dctl2), E_INVALIDARG);
    CHECK(dctl2 == NULL);
    if (dctl) CertFreeCTLContext(dctl);
    CTL_FIND_SUBJECT_PARA fp = { sizeof fp, NULL, CTL_CERT_SUBJECT_TYPE, (void *)leaf };
    /* bug: the subject type was compared with CTL_ANY_SUBJECT_TYPE, so certificates never matched */
    PCCTL_CONTEXT f = CertFindCTLInStore(s, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CTL_FIND_SUBJECT, &fp, NULL);
    CHECK(f && f->pCtlInfo->cCTLEntry == 1);
    if (f) CertFreeCTLContext(f);
    /* bug (CONST-9): CertVerifyCTLUsage and CertFindSubjectInCTL had the two subject types mixed up */
    CTL_ANY_SUBJECT_INFO any = { { (LPSTR)szOID_OIWSEC_sha1, { 0, NULL } }, { sizeof hash, hash } };
    CTL_VERIFY_USAGE_PARA vp = { sizeof vp, { 0, NULL }, 1, &s, 0, NULL };
    CTL_VERIFY_USAGE_STATUS vs = { sizeof vs };
    CTL_USAGE su = { 1, &usage };
    for (DWORD type = 1 /* CTL_ANY_SUBJECT_TYPE */; type <= 2 /* CTL_CERT_SUBJECT_TYPE */; type++) {
        void *subject = type == 2 ? (void *)leaf : (void *)&any;
        CHECKERR(CertVerifyCTLUsage(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, type, subject, &su, 0, &vp, &vs), CRYPT_E_NO_TRUSTED_SIGNER);   /* nobody signed it; signed ones: test_ctl_usage */
        PCCTL_CONTEXT cc = CertEnumCTLsInStore(s, NULL);
        CHECK(cc && CertFindSubjectInCTL(X509_ASN_ENCODING, type, subject, cc, 0) == &cc->pCtlInfo->rgCTLEntry[0]);
        if (cc) CertFreeCTLContext(cc);
    }
    CHECK(!CertVerifyCTLUsage(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 2, (void *)inter, &su, 0, &vp, &vs));
    fp.pvSubject = (void *)inter;
    CHECKERR(CertFindCTLInStore(s, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CTL_FIND_SUBJECT, &fp, NULL), CRYPT_E_NOT_FOUND);
    CertCloseStore(s, 0);
}

static void test_find(void)
{
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    const BYTE *ders[] = { fx_root_der, fx_inter_der, fx_leaf_der, fx_code_der, fx_ev_der };
    DWORD lens[] = { sizeof fx_root_der, sizeof fx_inter_der, sizeof fx_leaf_der, sizeof fx_code_der, sizeof fx_ev_der };
    for (int i = 0; i < 5; i++) CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, ders[i], lens[i], CERT_STORE_ADD_NEW, NULL);
    PCCERT_CONTEXT leaf = mk(fx_leaf_der, sizeof fx_leaf_der), inter = mk(fx_inter_der, sizeof fx_inter_der);
    BYTE h[20]; DWORD hl = 20;
    CertGetCertificateContextProperty(leaf, CERT_SHA1_HASH_PROP_ID, h, &hl);
    CRYPT_HASH_BLOB hb = { 20, h };
    PCCERT_CONTEXT f = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL);
    CHECK(f && f->cbCertEncoded == sizeof fx_leaf_der);
    CHECKERR(CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, f), CRYPT_E_NOT_FOUND);   /* prev is freed */
    WCHAR hs[64]; for (int i = 0; i < 20; i++) swprintf(hs + 2 * i, 3, L"%02X", h[i]);
    f = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_HASH_STR, hs, NULL);
    CHECK(f && f->cbCertEncoded == sizeof fx_leaf_der); CertFreeCertificateContext(f);
    /* names: exact blob, substring (case-insensitive), attributes */
    f = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_NAME, &inter->pCertInfo->Subject, NULL);
    CHECK(f && f->cbCertEncoded == sizeof fx_inter_der); CertFreeCertificateContext(f);
    int n = 0; f = NULL;
    while ((f = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_ISSUER_NAME, &inter->pCertInfo->Subject, f))) n++;
    CHECK(n == 3);
    f = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, L"EV.EXAMPLE", NULL);
    CHECK(f && f->cbCertEncoded == sizeof fx_ev_der); CertFreeCertificateContext(f);
    CHECKERR(CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, L"nobody", NULL), CRYPT_E_NOT_FOUND);
    char cn_oid[] = szOID_COMMON_NAME;
    /* the fixtures' names are UTF8Strings: compared as UTF-16 with CERT_UNICODE_IS_RDN_ATTRS_FLAG */
    CERT_RDN_ATTR ra = { cn_oid, CERT_RDN_UTF8_STRING, { 34, (BYTE *)L"code.example.test" } };
    CERT_RDN rdn = { 1, &ra };
    f = CertFindCertificateInStore(s, X509_ASN_ENCODING, CERT_UNICODE_IS_RDN_ATTRS_FLAG, CERT_FIND_SUBJECT_ATTR, &rdn, NULL);
    CHECK(f && f->cbCertEncoded == sizeof fx_code_der); CertFreeCertificateContext(f);
    CERT_RDN_ATTR ia = { cn_oid, 0, { 50, (BYTE *)L"Titania Test Intermediate" } };
    CERT_RDN irdn = { 1, &ia };
    CHECK(CertIsRDNAttrsInCertificateName(X509_ASN_ENCODING, CERT_UNICODE_IS_RDN_ATTRS_FLAG, &leaf->pCertInfo->Issuer, &irdn));
    ia.Value.cbData = 48;   /* a prefix is no match */
    CHECKERR(CertIsRDNAttrsInCertificateName(X509_ASN_ENCODING, CERT_UNICODE_IS_RDN_ATTRS_FLAG, &leaf->pCertInfo->Issuer, &irdn), CRYPT_E_NO_MATCH);
    CHECKERR(CertIsRDNAttrsInCertificateName(X509_ASN_ENCODING, CERT_UNICODE_IS_RDN_ATTRS_FLAG, &leaf->pCertInfo->Issuer, &rdn), CRYPT_E_NO_MATCH);
    CHECKERR(CertIsRDNAttrsInCertificateName(0, 0, &leaf->pCertInfo->Issuer, &rdn), ERROR_FILE_NOT_FOUND);
    /* issuer of, public key, key identifier, usage */
    f = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_ISSUER_OF, leaf, NULL);
    CHECK(f && f->cbCertEncoded == sizeof fx_inter_der); CertFreeCertificateContext(f);
    f = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_PUBLIC_KEY, &leaf->pCertInfo->SubjectPublicKeyInfo, NULL);
    CHECK(f && f->cbCertEncoded == sizeof fx_leaf_der); CertFreeCertificateContext(f);
    BYTE kid[20]; DWORD kl = 20;
    CertGetCertificateContextProperty(inter, CERT_KEY_IDENTIFIER_PROP_ID, kid, &kl);
    CRYPT_HASH_BLOB kb = { kl, kid };
    f = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_KEY_IDENTIFIER, &kb, NULL);
    CHECK(f && f->cbCertEncoded == sizeof fx_inter_der); CertFreeCertificateContext(f);
    LPSTR cs[] = { (LPSTR)szOID_PKIX_KP_CODE_SIGNING };
    CERT_ENHKEY_USAGE u = { 1, cs };
    n = 0; f = NULL;
    while ((f = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_ENHKEY_USAGE, &u, f))) n++;
    CHECK(n == 3);   /* code signing + root + intermediate (no EKU: any usage) */
    CERT_INFO ci; memset(&ci, 0, sizeof ci); ci.Issuer = leaf->pCertInfo->Issuer; ci.SerialNumber = leaf->pCertInfo->SerialNumber;
    f = CertGetSubjectCertificateFromStore(s, X509_ASN_ENCODING, &ci);
    CHECK(f && f->cbCertEncoded == sizeof fx_leaf_der); CertFreeCertificateContext(f);
    CHECKERR(CertGetSubjectCertificateFromStore(s, 0, &ci), E_INVALIDARG);
    CHECKERR(CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, NULL, NULL), CRYPT_E_NOT_FOUND);
    CHECKERR(CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, 0x7f0000, NULL, NULL), E_INVALIDARG);   /* unknown find type */
    CHECKERR(CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, (CERT_COMPARE_NAME << 16) | 1, &hb, NULL), E_INVALIDARG);   /* bad info flag */
    /* issuer lookup with checks */
    DWORD fl = CERT_STORE_SIGNATURE_FLAG | CERT_STORE_TIME_VALIDITY_FLAG;
    f = CertGetIssuerCertificateFromStore(s, leaf, NULL, &fl);
    CHECK(f && f->cbCertEncoded == sizeof fx_inter_der && fl == 0);
    CertFreeCertificateContext(f);
    PCCERT_CONTEXT root = mk(fx_root_der, sizeof fx_root_der);
    fl = 0;
    CHECKERR(CertGetIssuerCertificateFromStore(s, root, NULL, &fl), CRYPT_E_SELF_SIGNED);
    fl = 0x100;
    CHECKERR(CertGetIssuerCertificateFromStore(s, leaf, NULL, &fl), E_INVALIDARG);
    fl = CERT_STORE_SIGNATURE_FLAG;   /* a wrong issuer fails the signature check: the flag stays set */
    CHECK(CertVerifySubjectCertificateContext(leaf, root, &fl) && fl == CERT_STORE_SIGNATURE_FLAG);
    fl = CERT_STORE_SIGNATURE_FLAG | CERT_STORE_REVOCATION_FLAG;   /* no CRL in the issuer's store */
    /* bug: REVOCATION was cleared, so the certificate looked checked; it stays set next to NO_CRL */
    CHECK(CertVerifySubjectCertificateContext(leaf, inter, &fl) && fl == (CERT_STORE_NO_CRL_FLAG | CERT_STORE_REVOCATION_FLAG));
    fl = CERT_STORE_SIGNATURE_FLAG;
    CHECKERR(CertVerifySubjectCertificateContext(leaf, NULL, &fl), E_INVALIDARG);
    /* signatures and hashes */
    CHECK(CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void *)leaf, CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void *)inter, 0, NULL));
    CHECKERR(CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void *)leaf, CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void *)root, 0, NULL), NTE_BAD_SIGNATURE);
    CHECK(CryptVerifyCertificateSignature(0, X509_ASN_ENCODING, fx_inter_der, sizeof fx_inter_der, &root->pCertInfo->SubjectPublicKeyInfo));
    CHECKERR(CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, 9, (void *)leaf, CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void *)inter, 0, NULL), E_INVALIDARG);
    CHECKERR(CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void *)leaf, 9, (void *)inter, 0, NULL), E_INVALIDARG);
    PCCRL_CONTEXT crl = CertCreateCRLContext(X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl);
    CHECK(CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CRL, (void *)crl, CRYPT_VERIFY_CERT_SIGN_ISSUER_PUBKEY, &inter->pCertInfo->SubjectPublicKeyInfo, 0, NULL));
    CertFreeCRLContext(crl);
    BYTE hash[64]; DWORD hn = sizeof hash;
    CHECK(CryptHashCertificate2(L"SHA256", 0, NULL, fx_leaf_der, sizeof fx_leaf_der, hash, &hn) && hn == 32);
    CHECKERR(CryptHashCertificate2(L"NOPE", 0, NULL, fx_leaf_der, sizeof fx_leaf_der, hash, &hn), 0xC0000225);
    hn = 4;
    CHECKERR(CryptHashCertificate(0, CALG_SHA1, 0, fx_leaf_der, sizeof fx_leaf_der, hash, &hn), ERROR_MORE_DATA);
    hn = sizeof hash;
    CHECKERR(CryptHashCertificate(0, CALG_RC4, 0, fx_leaf_der, sizeof fx_leaf_der, hash, &hn), NTE_BAD_ALGID);
    hn = sizeof hash;
    CHECK(CryptHashPublicKeyInfo(0, 0, 0, X509_ASN_ENCODING, &leaf->pCertInfo->SubjectPublicKeyInfo, hash, &hn) && hn == 16);
    CHECKERR(CryptHashPublicKeyInfo(0, 0, 0, 0, &leaf->pCertInfo->SubjectPublicKeyInfo, hash, &hn), ERROR_FILE_NOT_FOUND);
    hn = sizeof hash;
    CHECK(CryptHashToBeSigned(0, X509_ASN_ENCODING, fx_leaf_der, sizeof fx_leaf_der, hash, &hn) && hn == 32);
    /* public keys into CNG handles */
    BCRYPT_KEY_HANDLE bk = NULL;
    CHECK(CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &leaf->pCertInfo->SubjectPublicKeyInfo, 0, NULL, &bk) && bk);
    if (bk) BCryptDestroyKey(bk);
    CHECKERR(CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, NULL, 0, NULL, &bk), E_INVALIDARG);
    int stores = 0;
    CHECK(CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, &stores, enum_cb) && stores >= 8);
    CHECKERR(CertEnumSystemStore(0, NULL, &stores, enum_cb), E_INVALIDARG);
    test_ctl_find(leaf, inter);
    CertFreeCertificateContext(root); CertFreeCertificateContext(leaf); CertFreeCertificateContext(inter);
    CertCloseStore(s, 0);
}
static void test_name_strings(void)
{
    PCCERT_CONTEXT c = mk(fx_leaf_der, sizeof fx_leaf_der);
    WCHAR s[256]; char a[256];
    CHECK(CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, s, 256) == 18 && !wcscmp(s, L"leaf.example.test"));
    CHECK(CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, s, 256) && !wcscmp(s, L"Titania Test Intermediate"));
    CHECK(CertGetNameStringW(c, CERT_NAME_DNS_TYPE, 0, NULL, s, 256) && !wcscmp(s, L"www.example.test"));
    DWORD n = CertGetNameStringW(c, CERT_NAME_DNS_TYPE, CERT_NAME_SEARCH_ALL_NAMES_FLAG, NULL, s, 256);
    CHECK(n == 17 + 20 + 1 && !wcscmp(s, L"www.example.test") && !wcscmp(s + 17, L"*.wild.example.test"));   /* a multi-string */
    CHECK(CertGetNameStringW(c, CERT_NAME_ATTR_TYPE, 0, (void *)szOID_ORGANIZATION_NAME, s, 256) && !wcscmp(s, L"Titania Test"));
    DWORD st = CERT_X500_NAME_STR;
    CHECK(CertGetNameStringW(c, CERT_NAME_RDN_TYPE, 0, &st, s, 256) && !wcscmp(s, L"C=DE, O=Titania Test, CN=leaf.example.test"));
    CHECK(CertGetNameStringW(c, CERT_NAME_EMAIL_TYPE, 0, NULL, s, 256) == 1 && !s[0]);   /* none: an empty string */
    CHECK(CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, NULL, 0) == 18);
    CHECK(CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, s, 5) == 5 && !wcscmp(s, L"leaf"));   /* truncated */
    CHECK(CertGetNameStringA(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, a, 256) == 18 && !strcmp(a, "leaf.example.test"));
    CRYPT_DATA_BLOB fn = { 10, (BYTE *)L"Fred\0" };
    CertSetCertificateContextProperty(c, CERT_FRIENDLY_NAME_PROP_ID, 0, &fn);
    CHECK(CertGetNameStringW(c, CERT_NAME_FRIENDLY_DISPLAY_TYPE, 0, NULL, s, 256) && !wcscmp(s, L"Fred"));
    CHECK(CertGetNameStringW(c, 77, 0, NULL, s, 256) == 1 && !s[0]);   /* unknown type */
    CHECK(CertGetNameStringW(NULL, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, s, 256) == 1);
    CertFreeCertificateContext(c);
}

/* ================================================================== chains */
static HCERTSTORE pki_store(void)
{
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, fx_inter_der, sizeof fx_inter_der, CERT_STORE_ADD_NEW, NULL);
    return s;
}
static HCERTCHAINENGINE pki_engine(void)
{
    HCERTSTORE roots = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CertAddEncodedCertificateToStore(roots, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_NEW, NULL);
    CERT_CHAIN_ENGINE_CONFIG cfg; memset(&cfg, 0, sizeof cfg);
    cfg.cbSize = sizeof cfg; cfg.hExclusiveRoot = roots;
    HCERTCHAINENGINE e = NULL;
    CHECK(CertCreateCertificateChainEngine(&cfg, &e) && e);
    CertCloseStore(roots, 0);
    return e;
}
static PCCERT_CHAIN_CONTEXT chain_of(HCERTCHAINENGINE eng, const BYTE *d, DWORD n, HCERTSTORE extra, DWORD flags, LPCSTR usage)
{
    PCCERT_CONTEXT c = mk(d, n);
    CERT_CHAIN_PARA p; memset(&p, 0, sizeof p); p.cbSize = sizeof p;
    LPSTR u = (LPSTR)usage;
    if (usage) { p.RequestedUsage.Usage.cUsageIdentifier = 1; p.RequestedUsage.Usage.rgpszUsageIdentifier = &u; }
    PCCERT_CHAIN_CONTEXT ch = NULL;
    CHECK(CertGetCertificateChain(eng, c, NULL, extra, &p, flags, NULL, &ch) && ch);
    CertFreeCertificateContext(c);
    return ch;
}
static DWORD policy(LPCSTR pol, PCCERT_CHAIN_CONTEXT ch, DWORD flags, void *extra, LONG *elem)
{
    CERT_CHAIN_POLICY_PARA pp = { sizeof pp, flags, extra };
    CERT_CHAIN_POLICY_STATUS ps = { sizeof ps };
    if (!ch || !CertVerifyCertificateChainPolicy(pol, ch, &pp, &ps)) return 0xffffffff;
    if (elem) *elem = ps.lElementIndex;
    return ps.dwError;
}
static void test_policy_debug_and_align(void)
{
    HCERTCHAINENGINE eng = pki_engine();
    HCERTSTORE extra = pki_store();
    /* M1 regression: AUTHTYPE_CLIENT with uninitialized/garbage pwszServerName on a failing chain
     * must not crash under TITANIA_DEBUG=1 */
    PCCERT_CHAIN_CONTEXT exp_ch = chain_of(eng, fx_expired_der, sizeof fx_expired_der, extra, 0, NULL);
    if (exp_ch) {
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl;
        memset(&ssl, 0, sizeof ssl);
        ssl.cbSize = sizeof ssl;
        ssl.dwAuthType = AUTHTYPE_CLIENT;
        ssl.pwszServerName = (WCHAR *)(ULONG_PTR)0xdeadbeef;
        CHECK(policy(CERT_CHAIN_POLICY_SSL, exp_ch, 0, &ssl, NULL) == (DWORD)CERT_E_EXPIRED);
        /* AUTHTYPE_SERVER with IGNORE_CERT_CN_INVALID and bogus pwszServerName on failing chain */
        ssl.dwAuthType = AUTHTYPE_SERVER;
        ssl.fdwChecks = SECURITY_FLAG_IGNORE_CERT_CN_INVALID;
        CHECK(policy(CERT_CHAIN_POLICY_SSL, exp_ch, 0, &ssl, NULL) == (DWORD)CERT_E_EXPIRED);
        /* N2: string policy OID and invalid pointer OID */
        CERT_CHAIN_POLICY_PARA pp = { sizeof pp, 0, NULL };
        CERT_CHAIN_POLICY_STATUS ps = { sizeof ps };
        CHECKERR(CertVerifyCertificateChainPolicy("1.2.3.4.5.6.7", exp_ch, &pp, &ps), ERROR_FILE_NOT_FOUND);
        CHECKERR(CertVerifyCertificateChainPolicy((LPCSTR)(ULONG_PTR)0xdeadbeef, exp_ch, &pp, &ps), ERROR_FILE_NOT_FOUND);
        CertFreeCertificateChain(exp_ch);
    }
    /* M4 regression: unaligned SSL_EXTRA_CERT_CHAIN_POLICY_PARA and EV_EXTRA_CERT_CHAIN_POLICY_STATUS */
    PCCERT_CHAIN_CONTEXT ch = chain_of(eng, fx_leaf_der, sizeof fx_leaf_der, extra, 0, szOID_PKIX_KP_SERVER_AUTH);
    if (ch) {
        unsigned char unal_ssl[sizeof(SSL_EXTRA_CERT_CHAIN_POLICY_PARA) + 8];
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl;
        memset(&ssl, 0, sizeof ssl);
        ssl.cbSize = sizeof ssl;
        ssl.dwAuthType = AUTHTYPE_SERVER;
        ssl.pwszServerName = (WCHAR *)L"www.example.test";
        memcpy(unal_ssl + 1, &ssl, sizeof ssl);
        CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, unal_ssl + 1, NULL) == 0);
        ssl.pwszServerName = (WCHAR *)L"wrong.example.test";
        memcpy(unal_ssl + 1, &ssl, sizeof ssl);
        CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, unal_ssl + 1, NULL) == (DWORD)CERT_E_CN_NO_MATCH);
        CertFreeCertificateChain(ch);
    }
    PCCERT_CHAIN_CONTEXT ev_ch = chain_of(eng, fx_ev_der, sizeof fx_ev_der, extra, 0, NULL);
    if (ev_ch) {
        unsigned char unal_evs[sizeof(EV_EXTRA_CERT_CHAIN_POLICY_STATUS) + 8];
        EV_EXTRA_CERT_CHAIN_POLICY_STATUS evs = { sizeof evs, 0, 0 };
        memcpy(unal_evs + 1, &evs, sizeof evs);
        CERT_CHAIN_POLICY_PARA pp = { sizeof pp, 0, NULL };
        CERT_CHAIN_POLICY_STATUS ps = { sizeof ps, 0, 0, 0, unal_evs + 1 };
        CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_EV, ev_ch, &pp, &ps) && ps.dwError == 0);
        memcpy(&evs, unal_evs + 1, sizeof evs);
        CHECK(evs.dwQualifiers != 0);
        CHECK(evs.dwQualifiers == 0x80 /* CERT_ROOT_PROGRAM_FLAG_ORG */);
        CertFreeCertificateChain(ev_ch);
    }
    CertCloseStore(extra, 0);
    CertFreeCertificateChainEngine(eng);
}

static void test_chains(void)
{
    HCERTCHAINENGINE eng = pki_engine();
    HCERTSTORE extra = pki_store();
    /* a good chain: three elements, trusted, the right info bits */
    PCCERT_CHAIN_CONTEXT ch = chain_of(eng, fx_leaf_der, sizeof fx_leaf_der, extra, 0, szOID_PKIX_KP_SERVER_AUTH);
    if (ch) {
        CHECK(ch->cChain == 1 && ch->rgpChain[0]->cElement == 3 && ch->TrustStatus.dwErrorStatus == 0);
        PCERT_SIMPLE_CHAIN sc = ch->rgpChain[0];
        CHECK(sc->rgpElement[0]->TrustStatus.dwInfoStatus & CERT_TRUST_HAS_KEY_MATCH_ISSUER);
        CHECK((sc->rgpElement[2]->TrustStatus.dwInfoStatus & CERT_TRUST_IS_SELF_SIGNED) && sc->rgpElement[2]->cbSize == sizeof(CERT_CHAIN_ELEMENT));
        CHECK(sc->rgpElement[2]->pCertContext->cbCertEncoded == sizeof fx_root_der);
        CHECK(!(ch->TrustStatus.dwInfoStatus & 0xf));   /* per-element bits stay out of the chain's */
        CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, NULL) == 0);
        /* SSL name matching: SAN DNS, wildcard (one label only), IP, mismatch */
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl; memset(&ssl, 0, sizeof ssl);
        ssl.cbSize = sizeof ssl; ssl.dwAuthType = AUTHTYPE_SERVER;
        ssl.pwszServerName = (WCHAR *)L"www.example.test"; CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, NULL) == 0);
        ssl.pwszServerName = (WCHAR *)L"WWW.Example.Test"; CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, NULL) == 0);
        ssl.pwszServerName = (WCHAR *)L"a.wild.example.test"; CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, NULL) == 0);
        ssl.pwszServerName = (WCHAR *)L"a.b.wild.example.test"; CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, NULL) == (DWORD)CERT_E_CN_NO_MATCH);
        ssl.pwszServerName = (WCHAR *)L"wild.example.test"; CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, NULL) == (DWORD)CERT_E_CN_NO_MATCH);
        ssl.pwszServerName = (WCHAR *)L"127.0.0.1"; CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, NULL) == 0);
        ssl.pwszServerName = (WCHAR *)L"leaf.example.test"; CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, NULL) == (DWORD)CERT_E_CN_NO_MATCH);   /* the CN does not count when SANs exist */
        ssl.fdwChecks = SECURITY_FLAG_IGNORE_CERT_CN_INVALID; CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, NULL) == 0);
        CHECK(policy(CERT_CHAIN_POLICY_BASIC_CONSTRAINTS, ch, 0, NULL, NULL) == 0);
        CHECK(policy(CERT_CHAIN_POLICY_AUTHENTICODE, ch, 0, NULL, NULL) == 0);   /* no EKU check of its own (Wine's chain.c on Windows) */
        CHECK(policy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, ch, 0, NULL, NULL) == (DWORD)CERT_E_UNTRUSTEDROOT);
        EV_EXTRA_CERT_CHAIN_POLICY_STATUS evs = { sizeof evs };
        CERT_CHAIN_POLICY_PARA pp = { sizeof pp, 0, NULL }; CERT_CHAIN_POLICY_STATUS ps = { sizeof ps, 0, 0, 0, &evs };
        CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_EV, ch, &pp, &ps) && ps.dwError != 0);   /* no EV policy in this certificate */
        CHECKERR(CertVerifyCertificateChainPolicy((LPCSTR)99, ch, &pp, &ps), ERROR_FILE_NOT_FOUND);
        PCCERT_CHAIN_CONTEXT dup = CertDuplicateCertificateChain(ch);
        CHECK(dup == ch);
        CertFreeCertificateChain(dup);
        CertFreeCertificateChain(ch);
    }
    ch = chain_of(eng, fx_ev_der, sizeof fx_ev_der, extra, 0, NULL);
    EV_EXTRA_CERT_CHAIN_POLICY_STATUS evs = { sizeof evs };
    CERT_CHAIN_POLICY_PARA pp = { sizeof pp, 0, NULL }; CERT_CHAIN_POLICY_STATUS ps = { sizeof ps, 0, 0, 0, &evs };
    CHECK(ch && CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_EV, ch, &pp, &ps) && ps.dwError == 0 && evs.dwQualifiers);
    CHECK(evs.dwQualifiers == 0x80 /* CERT_ROOT_PROGRAM_FLAG_ORG */);
    CertFreeCertificateChain(ch);
    ch = chain_of(eng, fx_code_der, sizeof fx_code_der, extra, 0, szOID_PKIX_KP_CODE_SIGNING);
    CHECK(ch && ch->TrustStatus.dwErrorStatus == 0 && policy(CERT_CHAIN_POLICY_AUTHENTICODE, ch, 0, NULL, NULL) == 0);
    CertFreeCertificateChain(ch);
    /* wrong usage */
    ch = chain_of(eng, fx_code_der, sizeof fx_code_der, extra, 0, szOID_PKIX_KP_SERVER_AUTH);
    LONG el = -2;
    CHECK(ch && (ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_VALID_FOR_USAGE) && policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, &el) == (DWORD)CERT_E_WRONG_USAGE && el == 0);
    CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, CERT_CHAIN_POLICY_IGNORE_WRONG_USAGE_FLAG, NULL, NULL) == 0);
    CertFreeCertificateChain(ch);
    /* expired */
    ch = chain_of(eng, fx_expired_der, sizeof fx_expired_der, extra, 0, NULL);
    CHECK(ch && ch->rgpChain[0]->rgpElement[0]->TrustStatus.dwErrorStatus == CERT_TRUST_IS_NOT_TIME_VALID && policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, &el) == (DWORD)CERT_E_EXPIRED && el == 0);
    CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, CERT_CHAIN_POLICY_IGNORE_NOT_TIME_VALID_FLAG, NULL, NULL) == 0);
    CertFreeCertificateChain(ch);
    {   /* the expired leaf at a time when it was valid */
        PCCERT_CONTEXT c = mk(fx_expired_der, sizeof fx_expired_der);
        CERT_CHAIN_PARA p = { sizeof p };
        FILETIME t = c->pCertInfo->NotBefore; t.dwHighDateTime += 1;
        PCCERT_CHAIN_CONTEXT c2 = NULL;
        CHECK(CertGetCertificateChain(eng, c, &t, extra, &p, 0, NULL, &c2) && c2 && !(c2->rgpChain[0]->rgpElement[0]->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_TIME_VALID));
        CertFreeCertificateChain(c2); CertFreeCertificateContext(c);
    }
    /* no intermediate: a partial chain */
    ch = chain_of(eng, fx_leaf_der, sizeof fx_leaf_der, NULL, 0, NULL);
    CHECK(ch && ch->rgpChain[0]->cElement == 1 && (ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN) && policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, NULL) == (DWORD)CERT_E_CHAINING);
    CertFreeCertificateChain(ch);
    /* the default engine does not trust the test root */
    HCERTSTORE withroot = pki_store();
    CertAddEncodedCertificateToStore(withroot, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_NEW, NULL);
    ch = chain_of(NULL, fx_leaf_der, sizeof fx_leaf_der, withroot, 0, NULL);
    CertCloseStore(withroot, 0);
    CHECK(ch && (ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT) && policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, &el) == (DWORD)CERT_E_UNTRUSTEDROOT && el == 2);
    CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, CERT_CHAIN_POLICY_ALLOW_UNKNOWN_CA_FLAG, NULL, NULL) == 0);
    CertFreeCertificateChain(ch);
    /* a root the user adds is trusted by the default engine from then on (it was built already) */
    HCERTSTORE uroot = CertOpenSystemStoreW(0, L"Root");
    PCCERT_CONTEXT ur = NULL;
    CHECK(CertAddEncodedCertificateToStore(uroot, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_REPLACE_EXISTING, &ur));
    ch = chain_of(NULL, fx_leaf_der, sizeof fx_leaf_der, extra, 0, NULL);
    CHECK(ch && ch->TrustStatus.dwErrorStatus == 0 && ch->rgpChain[0]->cElement == 3);
    CertFreeCertificateChain(ch);
    CHECK(ur && CertDeleteCertificateFromStore(ur));
    ch = chain_of(NULL, fx_leaf_der, sizeof fx_leaf_der, extra, 0, NULL);
    CHECK(ch && (ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN));   /* gone again */
    CertFreeCertificateChain(ch);
    CertCloseStore(uroot, 0);
    /* revocation: the revoked leaf with its CRL at hand; the good leaf with the CRL; offline without */
    HCERTSTORE withcrl = pki_store();
    CertAddEncodedCRLToStore(withcrl, X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl, CERT_STORE_ADD_NEW, NULL);
    ch = chain_of(eng, fx_rev_der, sizeof fx_rev_der, withcrl, CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, NULL);
    CHECK(ch && (ch->rgpChain[0]->rgpElement[0]->TrustStatus.dwErrorStatus & CERT_TRUST_IS_REVOKED) && policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, &el) == (DWORD)CRYPT_E_REVOKED && el == 0);
    CHECK(ch && ch->rgpChain[0]->rgpElement[0]->pRevocationInfo && ch->rgpChain[0]->rgpElement[0]->pRevocationInfo->dwRevocationResult == (DWORD)CRYPT_E_REVOKED);
    CertFreeCertificateChain(ch);
    ch = chain_of(eng, fx_leaf_der, sizeof fx_leaf_der, withcrl, CERT_CHAIN_REVOCATION_CHECK_END_CERT, NULL);
    CHECK(ch && ch->TrustStatus.dwErrorStatus == 0);
    CertFreeCertificateChain(ch);
    ch = chain_of(eng, fx_leaf_der, sizeof fx_leaf_der, extra, CERT_CHAIN_REVOCATION_CHECK_END_CERT, NULL);
    CHECK(ch && (ch->TrustStatus.dwErrorStatus & (CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION)) == (CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION));
    CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, &el) == (DWORD)CRYPT_E_REVOCATION_OFFLINE && el == 0);
    CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, CERT_CHAIN_POLICY_IGNORE_END_REV_UNKNOWN_FLAG, NULL, NULL) == 0);
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl = { { sizeof ssl }, AUTHTYPE_SERVER, SECURITY_FLAG_IGNORE_REVOCATION, (WCHAR *)L"www.example.test" };
    CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, NULL) == 0);
    CertFreeCertificateChain(ch);
    /* CertVerifyRevocation */
    CERT_REVOCATION_STATUS rs; memset(&rs, 0, sizeof rs);
    CHECKERR(CertVerifyRevocation(0, 0, 0, NULL, 0, NULL, &rs), E_INVALIDARG);
    rs.cbSize = sizeof rs;
    CHECK(CertVerifyRevocation(0, 0, 0, NULL, 0, NULL, &rs));
    PCCERT_CONTEXT rev = mk(fx_rev_der, sizeof fx_rev_der), leaf = mk(fx_leaf_der, sizeof fx_leaf_der), inter = mk(fx_inter_der, sizeof fx_inter_der), root = mk(fx_root_der, sizeof fx_root_der);
    CHECKERR(CertVerifyRevocation(0, 0, 1, (void **)&rev, 0, NULL, &rs), CRYPT_E_NO_REVOCATION_DLL);
    CERT_REVOCATION_PARA rp; memset(&rp, 0, sizeof rp);
    rp.cbSize = sizeof rp; rp.pIssuerCert = inter; rp.hCrlStore = withcrl;
    CHECKERR(CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (void **)&rev, 0, &rp, &rs), CRYPT_E_REVOKED);
    CHECK(rs.dwError == (DWORD)CRYPT_E_REVOKED && rs.dwIndex == 0 && rs.dwReason == CRL_REASON_KEY_COMPROMISE);
    CHECK(CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (void **)&leaf, 0, &rp, &rs) && rs.dwError == 0);
    rp.hCrlStore = NULL;
    CHECKERR(CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (void **)&leaf, 0, &rp, &rs), CRYPT_E_REVOCATION_OFFLINE);   /* a CDP, no CRL at hand */
    rp.pIssuerCert = root;
    CHECKERR(CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (void **)&inter, 0, &rp, &rs), CRYPT_E_NO_REVOCATION_CHECK);   /* no CDP at all */
    CHECKERR(CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (void **)&root, 0, NULL, &rs), CRYPT_E_NO_REVOCATION_CHECK);
    CertFreeCertificateContext(rev); CertFreeCertificateContext(leaf); CertFreeCertificateContext(inter); CertFreeCertificateContext(root);
    /* misuse */
    PCCERT_CONTEXT c = mk(fx_leaf_der, sizeof fx_leaf_der);
    CERT_CHAIN_PARA p = { sizeof p }; PCCERT_CHAIN_CONTEXT out = NULL;
    CHECKERR(CertGetCertificateChain(NULL, NULL, NULL, NULL, &p, 0, NULL, &out), E_INVALIDARG);
    CHECKERR(CertGetCertificateChain(NULL, c, NULL, NULL, NULL, 0, NULL, &out), E_INVALIDARG);
    CHECKERR(CertGetCertificateChain(NULL, c, NULL, NULL, &p, 0, NULL, NULL), E_INVALIDARG);
    CHECKERR(CertGetCertificateChain(NULL, c, NULL, NULL, &p, 0, (void *)1, &out), E_INVALIDARG);
    CHECKERR(CertGetCertificateChain((HCERTCHAINENGINE)c, c, NULL, NULL, &p, 0, NULL, &out), E_INVALIDARG);   /* not an engine */
    /* a zeroed CERT_CHAIN_PARA (cbSize 0) is accepted: no usage is asked for. Bug: E_INVALIDARG; the VC++ 2010 setup
     * engine builds the chain of its signed cabinet this way and gave up. A cbSize that ends before RequestedUsage
     * must not make it read the usage behind it (a wrong usage there would mark the chain). */
    {
        CERT_CHAIN_PARA z; memset(&z, 0, sizeof z);
        out = NULL;
        CHECK(CertGetCertificateChain(NULL, c, NULL, NULL, &z, 0, NULL, &out) && out && out->cChain == 1 && out->rgpChain[0]->cElement >= 1);
        if (out) CertFreeCertificateChain(out);
        LPSTR bogus = (LPSTR)"1.2.3.4.5.6.7";
        z.cbSize = 4; z.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND; z.RequestedUsage.Usage.cUsageIdentifier = 1; z.RequestedUsage.Usage.rgpszUsageIdentifier = &bogus;
        out = NULL;
        CHECK(CertGetCertificateChain(NULL, c, NULL, NULL, &z, 0, NULL, &out) && out && !(out->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_VALID_FOR_USAGE));
        if (out) CertFreeCertificateChain(out);
    }
    CertFreeCertificateContext(c);
    CERT_CHAIN_ENGINE_CONFIG cfg; memset(&cfg, 0, sizeof cfg); cfg.cbSize = 4; HCERTCHAINENGINE e2 = NULL;
    CHECKERR(CertCreateCertificateChainEngine(&cfg, &e2), E_INVALIDARG);
    CHECKERR(CertCreateCertificateChainEngine(NULL, &e2), E_INVALIDARG);
    cfg.cbSize = sizeof cfg;
    CHECK(CertCreateCertificateChainEngine(&cfg, &e2) && e2);
    CertFreeCertificateChainEngine(e2);
    cfg.cbSize = offsetof(CERT_CHAIN_ENGINE_CONFIG, dwExclusiveFlags);   /* bug: the Windows 7 size was rejected */
    e2 = NULL;
    CHECK(CertCreateCertificateChainEngine(&cfg, &e2) && e2);
    CertFreeCertificateChainEngine(e2);
    /* TrustedPeople: only with CERT_CHAIN_ENABLE_PEER_TRUST (bug: always) */
    HCERTSTORE tp = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"TrustedPeople");
    PCCERT_CONTEXT peer = NULL;
    CHECK(tp && CertAddEncodedCertificateToStore(tp, X509_ASN_ENCODING, fx_code_der, sizeof fx_code_der, CERT_STORE_ADD_NEW, &peer));
    PCCERT_CHAIN_CONTEXT pc = chain_of(NULL, fx_code_der, sizeof fx_code_der, NULL, 0, NULL);
    CHECK(pc && !(pc->rgpChain[0]->rgpElement[0]->TrustStatus.dwInfoStatus & CERT_TRUST_IS_PEER_TRUSTED) && pc->TrustStatus.dwErrorStatus);
    if (pc) CertFreeCertificateChain(pc);
    pc = chain_of(NULL, fx_code_der, sizeof fx_code_der, NULL, CERT_CHAIN_ENABLE_PEER_TRUST, NULL);
    CHECK(pc && (pc->rgpChain[0]->rgpElement[0]->TrustStatus.dwInfoStatus & CERT_TRUST_IS_PEER_TRUSTED));
    if (pc) CertFreeCertificateChain(pc);
    if (peer) CertDeleteCertificateFromStore(peer);
    CertCloseStore(tp, 0);
    CertFreeCertificateChainEngine(NULL);
    CertFreeCertificateChain(NULL);
    CHECKERR(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, NULL, NULL, &ps), E_INVALIDARG);
    CertCloseStore(withcrl, 0);
    CertCloseStore(extra, 0);
    CertFreeCertificateChainEngine(eng);
}
static BOOL WINAPI accept_all(PCCERT_CONTEXT c, void *arg) { (void)c; (*(int *)arg)++; return TRUE; }
/* Microsoft Code Signing PCA (2007-2012, SHA-1 3036E3B2...81445166), issued by "Microsoft Root Authority" (1997): the
 * intermediate certificate under the signatures of Microsoft's installers of 2007-2011. Its issuer is named by the old
 * authority key identifier (2.5.29.1: a 16-byte key identifier no certificate has as its own, plus issuer and serial). */
static const BYTE ms_pca_2007[] = {
    0x30,0x82,0x04,0x60,0x30,0x82,0x03,0x4c,0xa0,0x03,0x02,0x01,0x02,0x02,0x0a,0x2e,0xab,0x11,0xdc,0x50,0xff,0x5c,0x9d,0xcb,
    0xc0,0x30,0x09,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1d,0x05,0x00,0x30,0x70,0x31,0x2b,0x30,0x29,0x06,0x03,0x55,0x04,0x0b,0x13,
    0x22,0x43,0x6f,0x70,0x79,0x72,0x69,0x67,0x68,0x74,0x20,0x28,0x63,0x29,0x20,0x31,0x39,0x39,0x37,0x20,0x4d,0x69,0x63,0x72,
    0x6f,0x73,0x6f,0x66,0x74,0x20,0x43,0x6f,0x72,0x70,0x2e,0x31,0x1e,0x30,0x1c,0x06,0x03,0x55,0x04,0x0b,0x13,0x15,0x4d,0x69,
    0x63,0x72,0x6f,0x73,0x6f,0x66,0x74,0x20,0x43,0x6f,0x72,0x70,0x6f,0x72,0x61,0x74,0x69,0x6f,0x6e,0x31,0x21,0x30,0x1f,0x06,
    0x03,0x55,0x04,0x03,0x13,0x18,0x4d,0x69,0x63,0x72,0x6f,0x73,0x6f,0x66,0x74,0x20,0x52,0x6f,0x6f,0x74,0x20,0x41,0x75,0x74,
    0x68,0x6f,0x72,0x69,0x74,0x79,0x30,0x1e,0x17,0x0d,0x30,0x37,0x30,0x38,0x32,0x32,0x32,0x32,0x33,0x31,0x30,0x32,0x5a,0x17,
    0x0d,0x31,0x32,0x30,0x38,0x32,0x35,0x30,0x37,0x30,0x30,0x30,0x30,0x5a,0x30,0x79,0x31,0x0b,0x30,0x09,0x06,0x03,0x55,0x04,
    0x06,0x13,0x02,0x55,0x53,0x31,0x13,0x30,0x11,0x06,0x03,0x55,0x04,0x08,0x13,0x0a,0x57,0x61,0x73,0x68,0x69,0x6e,0x67,0x74,
    0x6f,0x6e,0x31,0x10,0x30,0x0e,0x06,0x03,0x55,0x04,0x07,0x13,0x07,0x52,0x65,0x64,0x6d,0x6f,0x6e,0x64,0x31,0x1e,0x30,0x1c,
    0x06,0x03,0x55,0x04,0x0a,0x13,0x15,0x4d,0x69,0x63,0x72,0x6f,0x73,0x6f,0x66,0x74,0x20,0x43,0x6f,0x72,0x70,0x6f,0x72,0x61,
    0x74,0x69,0x6f,0x6e,0x31,0x23,0x30,0x21,0x06,0x03,0x55,0x04,0x03,0x13,0x1a,0x4d,0x69,0x63,0x72,0x6f,0x73,0x6f,0x66,0x74,
    0x20,0x43,0x6f,0x64,0x65,0x20,0x53,0x69,0x67,0x6e,0x69,0x6e,0x67,0x20,0x50,0x43,0x41,0x30,0x82,0x01,0x22,0x30,0x0d,0x06,
    0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00,0x03,0x82,0x01,0x0f,0x00,0x30,0x82,0x01,0x0a,0x02,0x82,0x01,
    0x01,0x00,0xb7,0x79,0x7d,0xd6,0x5d,0xb3,0x45,0x39,0xa8,0x34,0xac,0x31,0xda,0xf9,0x25,0x35,0x49,0x77,0xc0,0xfb,0x1f,0x9e,
    0xc7,0x45,0x71,0xef,0xd1,0x46,0xe8,0xd4,0x8c,0xc3,0x6b,0x4c,0x52,0x62,0xf4,0x99,0x02,0xc3,0x4d,0xd8,0x49,0x6c,0x2f,0x24,
    0x3e,0x65,0xbf,0xce,0x23,0xb7,0x0b,0x48,0xb7,0x7f,0x75,0xdd,0x45,0xbd,0xaa,0x8f,0x0e,0x50,0xc5,0x25,0x2b,0xf2,0xa0,0xe7,
    0x0d,0x23,0x1f,0xd1,0x41,0x24,0xfa,0x62,0x99,0xcf,0x19,0x45,0xa5,0x93,0x4a,0x1f,0x99,0xcd,0xb3,0x2f,0x22,0xc3,0x4a,0x2d,
    0x7c,0x6f,0xd9,0x15,0x1e,0x3b,0x8c,0x39,0x10,0x39,0xdd,0xbd,0x29,0xf4,0x66,0x3b,0x2d,0x01,0x32,0xff,0xfe,0x27,0x48,0xa6,
    0xb5,0x6c,0x01,0x87,0x9c,0xfb,0xba,0xb2,0x63,0x7f,0x82,0xf9,0x5c,0xa0,0x81,0x84,0x85,0x8e,0xb0,0xf2,0xb8,0x94,0xa3,0xcf,
    0x38,0xa6,0x50,0x85,0x17,0x27,0x87,0x4e,0xdd,0x30,0xf6,0x00,0x3d,0xf4,0xc6,0xf9,0x3d,0x81,0xbe,0x86,0xed,0x6c,0x39,0xa7,
    0x2e,0x34,0xf6,0xb4,0x2e,0xaf,0x0a,0x7d,0x62,0x91,0x78,0x66,0x9c,0x98,0x73,0x0d,0x86,0xaf,0xf2,0xc4,0xf3,0x20,0xb9,0x4f,
    0x12,0x8d,0x63,0xcb,0x2c,0xd9,0x32,0x45,0x19,0xee,0xbb,0x4a,0x96,0x3b,0x50,0x53,0x18,0xce,0x66,0x51,0x79,0xaa,0xad,0x87,
    0xc8,0x56,0x3e,0x9f,0x82,0x50,0x88,0x6e,0x05,0xb1,0x35,0xc1,0x7b,0x24,0xbd,0x52,0x66,0x3d,0x99,0x4e,0xcc,0x2b,0x7e,0x33,
    0x6e,0x84,0x47,0x06,0xd1,0x9e,0xd0,0x4a,0x86,0x02,0x6e,0x86,0x00,0xa4,0xc0,0x87,0xdf,0x53,0x02,0x03,0x01,0x00,0x01,0xa3,
    0x81,0xfa,0x30,0x81,0xf7,0x30,0x13,0x06,0x03,0x55,0x1d,0x25,0x04,0x0c,0x30,0x0a,0x06,0x08,0x2b,0x06,0x01,0x05,0x05,0x07,
    0x03,0x03,0x30,0x81,0xa2,0x06,0x03,0x55,0x1d,0x01,0x04,0x81,0x9a,0x30,0x81,0x97,0x80,0x10,0x5b,0xd0,0x70,0xef,0x69,0x72,
    0x9e,0x23,0x51,0x7e,0x14,0xb2,0x4d,0x8e,0xff,0xcb,0xa1,0x72,0x30,0x70,0x31,0x2b,0x30,0x29,0x06,0x03,0x55,0x04,0x0b,0x13,
    0x22,0x43,0x6f,0x70,0x79,0x72,0x69,0x67,0x68,0x74,0x20,0x28,0x63,0x29,0x20,0x31,0x39,0x39,0x37,0x20,0x4d,0x69,0x63,0x72,
    0x6f,0x73,0x6f,0x66,0x74,0x20,0x43,0x6f,0x72,0x70,0x2e,0x31,0x1e,0x30,0x1c,0x06,0x03,0x55,0x04,0x0b,0x13,0x15,0x4d,0x69,
    0x63,0x72,0x6f,0x73,0x6f,0x66,0x74,0x20,0x43,0x6f,0x72,0x70,0x6f,0x72,0x61,0x74,0x69,0x6f,0x6e,0x31,0x21,0x30,0x1f,0x06,
    0x03,0x55,0x04,0x03,0x13,0x18,0x4d,0x69,0x63,0x72,0x6f,0x73,0x6f,0x66,0x74,0x20,0x52,0x6f,0x6f,0x74,0x20,0x41,0x75,0x74,
    0x68,0x6f,0x72,0x69,0x74,0x79,0x82,0x0f,0x00,0xc1,0x00,0x8b,0x3c,0x3c,0x88,0x11,0xd1,0x3e,0xf6,0x63,0xec,0xdf,0x40,0x30,
    0x0f,0x06,0x03,0x55,0x1d,0x13,0x01,0x01,0xff,0x04,0x05,0x30,0x03,0x01,0x01,0xff,0x30,0x1d,0x06,0x03,0x55,0x1d,0x0e,0x04,
    0x16,0x04,0x14,0xcc,0x1d,0xce,0x76,0x00,0x70,0x5b,0xaf,0xf1,0xda,0xc4,0x4e,0x9a,0x51,0x44,0x2e,0xa3,0x44,0x63,0xf0,0x30,
    0x0b,0x06,0x03,0x55,0x1d,0x0f,0x04,0x04,0x03,0x02,0x01,0x86,0x30,0x09,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1d,0x05,0x00,0x03,
    0x82,0x01,0x01,0x00,0x7b,0xab,0xae,0x7e,0x4a,0x26,0xf2,0xce,0xbc,0x4e,0x74,0xa2,0x58,0x27,0x74,0x2a,0x75,0xb3,0x86,0xfd,
    0xab,0x4c,0x94,0x78,0x00,0x4d,0xe9,0xca,0xeb,0x18,0xdc,0x69,0xc5,0x0e,0xa2,0x7c,0xf3,0x02,0x43,0xc6,0xca,0x87,0xcc,0xf8,
    0x53,0xcc,0xc2,0x9f,0xbd,0x56,0x6f,0xf0,0x63,0x44,0xa9,0x44,0x00,0xee,0x96,0xc8,0x9a,0xd5,0x1c,0xb8,0x0b,0x9f,0x19,0x0d,
    0x94,0xd7,0xda,0x1e,0xad,0x29,0x7d,0xef,0xed,0xa6,0x73,0xac,0x8f,0xde,0x39,0x8e,0x3d,0x98,0x6a,0xbc,0x38,0x6d,0xd2,0x88,
    0xaf,0x23,0xfd,0xdf,0xe9,0xd6,0x69,0x09,0x91,0x88,0xbd,0xfe,0xe1,0x00,0xbb,0x34,0xf3,0xf7,0x7c,0xf9,0x10,0x12,0x2e,0x05,
    0xeb,0x29,0x96,0x93,0x42,0x6b,0x28,0x71,0xb7,0x38,0x8f,0xe0,0x07,0x0d,0xc9,0x5d,0x68,0xcd,0xbd,0x80,0x41,0x6b,0x66,0xa8,
    0xbb,0xb7,0xbb,0x8e,0x34,0xca,0xf2,0x03,0x10,0x7c,0x7a,0xf5,0xd2,0xe0,0x42,0xdf,0x7b,0xfe,0xe1,0xe1,0xac,0xfe,0xf6,0xdf,
    0xd5,0x0d,0xb3,0x70,0xd6,0x92,0xe3,0x4f,0xb6,0x38,0xa2,0x7c,0x2d,0xd4,0x3d,0xdb,0x34,0x0b,0x62,0x37,0x02,0x9f,0x81,0x6a,
    0x23,0x89,0xf6,0x5c,0x63,0x8f,0xb0,0x5a,0xbb,0x39,0xd7,0x60,0x8c,0x55,0x84,0x1a,0x33,0xf5,0x3b,0x98,0xa0,0x82,0x0c,0xa2,
    0x5f,0x8b,0xb3,0x2c,0xb7,0xa1,0xa5,0xcb,0xab,0xda,0x20,0xb6,0xbf,0x30,0x19,0x85,0x20,0x14,0x0d,0x2a,0xbc,0x52,0xf4,0x41,
    0xe0,0x5e,0x30,0xe3,0x92,0x28,0x69,0x87,0xc1,0x70,0xe2,0xf3,0xa7,0xab,0xce,0x80,0x42,0x72,0x76,0x0e };
/* A chain of a Microsoft-signed file ends at Microsoft's root, which the Root store holds as on Windows. Bugs (the
 * VC++ 2010 setup engine refused its own cabinet): the store had the host's CA bundle only; the old authority key
 * identifier's key id was compared before its issuer and serial, so the PCA never matched the root; a v3 root without
 * basic constraints counted as "not a CA". */
static void test_microsoft_chain(void)
{
    PCCERT_CONTEXT pca = mk(ms_pca_2007, sizeof ms_pca_2007);
    CHECK(pca != NULL);
    if (!pca) return;
    SYSTEMTIME st = { 2011, 6, 0, 1, 12, 0, 0, 0 }; FILETIME when;   /* inside both validity periods */
    SystemTimeToFileTime(&st, &when);
    CERT_CHAIN_PARA p = { sizeof p }; PCCERT_CHAIN_CONTEXT ch = NULL;
    CHECK(CertGetCertificateChain(NULL, pca, &when, NULL, &p, 0, NULL, &ch) && ch);
    if (ch) {
        CHECK(ch->cChain == 1 && ch->rgpChain[0]->cElement == 2);
        CHECK(!(ch->TrustStatus.dwErrorStatus & (CERT_TRUST_IS_PARTIAL_CHAIN | CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_INVALID_BASIC_CONSTRAINTS |
                                                 CERT_TRUST_IS_NOT_SIGNATURE_VALID | CERT_TRUST_IS_NOT_TIME_VALID)));
        if (ch->rgpChain[0]->cElement == 2) {
            PCERT_CHAIN_ELEMENT root = ch->rgpChain[0]->rgpElement[1];
            char name[128] = "";
            CertGetNameStringA(root->pCertContext, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, sizeof name);
            CHECK(!strcmp(name, "Microsoft Root Authority"));
            CHECK(root->TrustStatus.dwInfoStatus & CERT_TRUST_IS_SELF_SIGNED);
            CHECK(ch->rgpChain[0]->rgpElement[0]->TrustStatus.dwInfoStatus & CERT_TRUST_HAS_EXACT_MATCH_ISSUER);   /* by issuer and serial number */
            BYTE sha1[20]; DWORD n = sizeof sha1;
            static const BYTE want[20] = { 0xA4, 0x34, 0x89, 0x15, 0x9A, 0x52, 0x0F, 0x0D, 0x93, 0xD0, 0x32, 0xCC, 0xAF, 0x37, 0xE7, 0xFE, 0x20, 0xA8, 0xB4, 0x19 };
            CHECK(CertGetCertificateContextProperty(root->pCertContext, CERT_SHA1_HASH_PROP_ID, sha1, &n) && n == 20 && !memcmp(sha1, want, 20));
        }
        CERT_CHAIN_POLICY_PARA pp = { sizeof pp }; CERT_CHAIN_POLICY_STATUS ps = { sizeof ps };
        CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, ch, &pp, &ps) && ps.dwError == 0);
        memset(&ps, 0, sizeof ps); ps.cbSize = sizeof ps;
        CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, ch, &pp, &ps) && ps.dwError == 0);
        CertFreeCertificateChain(ch);
    }
    /* Audit Critical #2: CERT_CHAIN_POLICY_MICROSOFT_ROOT must reject forged signatures and expired certs */
    {
        BYTE forged[sizeof ms_pca_2007];
        memcpy(forged, ms_pca_2007, sizeof forged);
        forged[sizeof forged - 1] ^= 0x01;   /* corrupt RSA signature bit while keeping Issuer = Microsoft Root Authority */
        PCCERT_CONTEXT bad = mk(forged, sizeof forged);
        CHECK(bad != NULL);
        if (bad) {
            ch = NULL;
            CHECK(CertGetCertificateChain(NULL, bad, &when, NULL, &p, 0, NULL, &ch) && ch);
            if (ch) {
                CHECK(ch->rgpChain[0]->cElement == 2 && (ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_SIGNATURE_VALID));
                CERT_CHAIN_POLICY_PARA pp = { sizeof pp }; CERT_CHAIN_POLICY_STATUS ps = { sizeof ps };
                CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, ch, &pp, &ps) &&
                      ps.dwError == (DWORD)TRUST_E_CERT_SIGNATURE);
                CertFreeCertificateChain(ch);
            }
            CertFreeCertificateContext(bad);
        }
    }
    /* today both certificates are expired: the chain is still complete, only its time is wrong */
    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, pca, NULL, NULL, &p, 0, NULL, &ch) && ch);
    if (ch) {
        CHECK(ch->rgpChain[0]->cElement == 2 && (ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_TIME_VALID) &&
              !(ch->TrustStatus.dwErrorStatus & (CERT_TRUST_IS_PARTIAL_CHAIN | CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_INVALID_BASIC_CONSTRAINTS)));
        CERT_CHAIN_POLICY_PARA pp = { sizeof pp }; CERT_CHAIN_POLICY_STATUS ps = { sizeof ps };
        CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, ch, &pp, &ps) &&
              ps.dwError == 0);   /* Windows' Microsoft root policy does not check the time (Wine's chain.c, chain32) */
        CertFreeCertificateChain(ch);
    }
    /* Review Low #1: 0x10000 (MICROSOFT_ROOT ENABLE_TEST_ROOT_FLAG) must not mask CERT_TRUST_IS_EXPLICIT_DISTRUST */
    {
        HCERTSTORE dis = CertOpenSystemStoreW(0, L"Disallowed");
        PCCERT_CONTEXT added = NULL;
        CHECK(dis && CertAddEncodedCertificateToStore(dis, X509_ASN_ENCODING, ms_pca_2007, sizeof ms_pca_2007, CERT_STORE_ADD_REPLACE_EXISTING, &added));
        ch = NULL;
        CHECK(CertGetCertificateChain(NULL, pca, &when, NULL, &p, 0, NULL, &ch) && ch);
        if (ch) {
            CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_EXPLICIT_DISTRUST);
            CERT_CHAIN_POLICY_PARA pp = { sizeof pp, 0x10000 /* ENABLE_TEST_ROOT_FLAG */, NULL };
            CERT_CHAIN_POLICY_STATUS ps = { sizeof ps };
            CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, ch, &pp, &ps) &&
                  ps.dwError == (DWORD)TRUST_E_EXPLICIT_DISTRUST);
            CertFreeCertificateChain(ch);
        }
        if (added) CHECK(CertDeleteCertificateFromStore(added));
        if (dis) CertCloseStore(dis, 0);
    }
    /* Audit High #11: unenforced critical extensions (PolicyMappings, PolicyConstraints, InhibitAnyPolicy) fail closed; NameConstraints (2.5.29.30) is enforced */
    {
        static const char *const unenforced[] = { "2.5.29.33", "2.5.29.36", "2.5.29.54" };
        BYTE seq_empty[] = { 0x30, 0x00 };
        BYTE subj_der[256]; DWORD subj_len = sizeof subj_der;
        CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=CritExtTest", CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL));
        CERT_NAME_BLOB subj = { subj_len, subj_der };
        for (int i = 0; i < 3; i++) {
            CERT_EXTENSION ext = { (LPSTR)unenforced[i], TRUE, { sizeof seq_empty, seq_empty } };
            CERT_EXTENSIONS exts = { 1, &ext };
            PCCERT_CONTEXT cc = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, &exts);
            CHECK(cc != NULL);
            if (cc) {
                ch = NULL;
                CHECK(CertGetCertificateChain(NULL, cc, NULL, NULL, &p, 0, NULL, &ch) && ch);
                if (ch) {
                    CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_HAS_NOT_SUPPORTED_CRITICAL_EXT) != 0);
                    CERT_CHAIN_POLICY_PARA pp = { sizeof pp, CERT_CHAIN_POLICY_ALLOW_UNKNOWN_CA_FLAG, NULL };
                    CERT_CHAIN_POLICY_STATUS ps = { sizeof ps };
                    CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, ch, &pp, &ps) &&
                          ps.dwError == (DWORD)CERT_E_CRITICAL);
                    CertFreeCertificateChain(ch);
                }
                CertFreeCertificateContext(cc);
            }
        }
    }
    /* Microsoft's roots are in the Root store: the 1997, 2001, 2010 and 2011 ones, by thumbprint */
    HCERTSTORE rootst = CertOpenSystemStoreA(0, "Root");
    CHECK(rootst != NULL);
    static const BYTE prints[4][20] = {
        { 0xA4, 0x34, 0x89, 0x15, 0x9A, 0x52, 0x0F, 0x0D, 0x93, 0xD0, 0x32, 0xCC, 0xAF, 0x37, 0xE7, 0xFE, 0x20, 0xA8, 0xB4, 0x19 },
        { 0xCD, 0xD4, 0xEE, 0xAE, 0x60, 0x00, 0xAC, 0x7F, 0x40, 0xC3, 0x80, 0x2C, 0x17, 0x1E, 0x30, 0x14, 0x80, 0x30, 0xC0, 0x72 },
        { 0x3B, 0x1E, 0xFD, 0x3A, 0x66, 0xEA, 0x28, 0xB1, 0x66, 0x97, 0x39, 0x47, 0x03, 0xA7, 0x2C, 0xA3, 0x40, 0xA0, 0x5B, 0xD5 },
        { 0x8F, 0x43, 0x28, 0x8A, 0xD2, 0x72, 0xF3, 0x10, 0x3B, 0x6F, 0xB1, 0x42, 0x84, 0x85, 0xEA, 0x30, 0x14, 0xC0, 0xBC, 0xFE } };
    for (int i = 0; i < 4 && rootst; i++) {
        CRYPT_HASH_BLOB hb = { 20, (BYTE *)prints[i] };
        PCCERT_CONTEXT c = CertFindCertificateInStore(rootst, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL);
        CHECK(c != NULL);
        if (c) CertFreeCertificateContext(c);
    }
    if (rootst) CertCloseStore(rootst, 0);
    CertFreeCertificateContext(pca);
}

#ifndef CERT_CHAIN_POLICY_IGNORE_WEAK_SIGNATURE_FLAG
#define CERT_CHAIN_POLICY_IGNORE_WEAK_SIGNATURE_FLAG 0x08000000
#endif
/* ---- topic 101: the Microsoft Root Program (automatic root update), weak hashes, Microsoft's disallowed list ---- */
static HCERTSTORE store_of(const BYTE *d, DWORD n)
{
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, d, n, CERT_STORE_ADD_NEW, NULL);
    return s;
}
static void set_hklm_value(const WCHAR *key, const WCHAR *name, DWORD type, const void *data, DWORD n)
{
    if (!data) { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, key, name); return; }
    CHECK(RegSetKeyValueW(HKEY_LOCAL_MACHINE, key, name, type, data, n) == ERROR_SUCCESS);
}
static BOOL write_file(const WCHAR *path, const BYTE *d, DWORD n)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD done = 0;
    BOOL ok = h != INVALID_HANDLE_VALUE && WriteFile(h, d, n, &done, NULL) && done == n;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return ok;
}
static void test_auto_root_update(void)
{
    static const WCHAR autoupd[] = L"Software\\Microsoft\\SystemCertificates\\AuthRoot\\AutoUpdate";
    static const WCHAR policy_key[] = L"Software\\Policies\\Microsoft\\SystemCertificates\\AuthRoot";
    DWORD e;
    /* a root of the program in hand (here an additional store; in a signature the same). Bug: it was
     * CERT_TRUST_IS_UNTRUSTED_ROOT, as no Linux CA bundle has Microsoft's code signing roots */
    HCERTSTORE extra = store_of(tr_idv_root, sizeof tr_idv_root);
    PCCERT_CHAIN_CONTEXT ch = chain_of(NULL, tr_idv_inter, sizeof tr_idv_inter, extra, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, szOID_PKIX_KP_CODE_SIGNING);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT); CertFreeCertificateChain(ch); }
    ch = chain_of(NULL, tr_idv_inter, sizeof tr_idv_inter, extra, 0, szOID_PKIX_KP_CODE_SIGNING);
    if (ch) {
        e = ch->TrustStatus.dwErrorStatus;
        CHECK(e == 0 && ch->rgpChain[0]->cElement == 2);
        CHECK(ch->rgpChain[0]->rgpElement[1]->TrustStatus.dwInfoStatus & CERT_TRUST_IS_SELF_SIGNED);
        CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, NULL) == 0);
        CertFreeCertificateChain(ch);
    }
    /* the program restricts this root to code signing and time stamping */
    ch = chain_of(NULL, tr_idv_inter, sizeof tr_idv_inter, extra, 0, szOID_PKIX_KP_SERVER_AUTH);
    if (ch) {
        CHECK(ch->rgpChain[0]->cElement == 2 && (ch->rgpChain[0]->rgpElement[1]->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_VALID_FOR_USAGE));
        CHECK(!(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT));
        CertFreeCertificateChain(ch);
    }
    CertCloseStore(extra, 0);
    /* installed into the machine's AuthRoot store with the program's usages, as Windows does */
    HCERTSTORE ar = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"AuthRoot");
    CHECK(ar != NULL);
    BYTE sha1[20] = { 0xF4,0x00,0x42,0xE2,0xE5,0xF7,0xE8,0xEF,0x81,0x89,0xFE,0xD1,0x55,0x19,0xAE,0xCE,0x42,0xC3,0xBF,0xA2 };
    CRYPT_HASH_BLOB hb = { 20, sha1 };
    PCCERT_CONTEXT inst = ar ? CertFindCertificateInStore(ar, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL) : NULL;
    CHECK(inst != NULL);
    if (inst) {
        BYTE u[256]; DWORD un = sizeof u;
        CHECK(CertGetCertificateContextProperty(inst, CERT_ENHKEY_USAGE_PROP_ID, u, &un));
        CERT_ENHKEY_USAGE *eu = NULL; DWORD eun = 0;
        CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, u, un, CRYPT_DECODE_ALLOC_FLAG, NULL, &eu, &eun));
        if (eu) { CHECK(eu->cUsageIdentifier == 2 && !strcmp(eu->rgpszUsageIdentifier[0], szOID_PKIX_KP_CODE_SIGNING)); LocalFree(eu); }
        CertFreeCertificateContext(inst);
    }
    if (ar) CertCloseStore(ar, 0);

    /* the program's roots for code signing and time stamping are compiled in (review 101 F6: offline and
     * sandboxed runs had partial chains): found without RootDirUrl or the network, also with
     * CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, as an up-to-date Windows has them cached. The DisableRootAutoUpdate
     * policy keeps them out (checked first: once installed, a root is in hand). */
    WCHAR tmp[MAX_PATH], good[MAX_PATH], bad[MAX_PATH], file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(good, MAX_PATH, L"%lsautoroot_good", tmp); swprintf(bad, MAX_PATH, L"%lsautoroot_bad", tmp);
    CreateDirectoryW(good, NULL); CreateDirectoryW(bad, NULL);
    DWORD one = 1;
    set_hklm_value(policy_key, L"DisableRootAutoUpdate", REG_DWORD, &one, sizeof one);
    ch = chain_of(NULL, tr_g5_inter, sizeof tr_g5_inter, NULL, 0, szOID_PKIX_KP_CODE_SIGNING);
    if (ch) { CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN) && ch->rgpChain[0]->cElement == 1); CertFreeCertificateChain(ch); }
    set_hklm_value(policy_key, L"DisableRootAutoUpdate", 0, NULL, 0);
    set_hklm_value(autoupd, L"RootDirUrl", REG_SZ, bad, (DWORD)(wcslen(bad) + 1) * 2);   /* empty: no file there */
    ch = chain_of(NULL, tr_g5_inter, sizeof tr_g5_inter, NULL, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, szOID_PKIX_KP_CODE_SIGNING);
    if (ch) {
        CHECK(ch->TrustStatus.dwErrorStatus == 0 && ch->rgpChain[0]->cElement == 2);
        CHECK(ch->rgpChain[0]->cElement == 2 && ch->rgpChain[0]->rgpElement[1]->pCertContext->cbCertEncoded == sizeof tr_g5_root &&
              !memcmp(ch->rgpChain[0]->rgpElement[1]->pCertContext->pbCertEncoded, tr_g5_root, sizeof tr_g5_root));
        CertFreeCertificateChain(ch);
    }

    /* a missing issuer that the program lists and that is not compiled in: fetched by thumbprint from RootDirUrl
     * (a directory here). Bug: the chain stayed partial (CERT_TRUST_IS_PARTIAL_CHAIN). The leaves' signatures are a
     * throwaway key's, so they stay CERT_TRUST_IS_NOT_SIGNATURE_VALID; the root is what counts. */
    swprintf(file, MAX_PATH, L"%ls\\0F523A6B4E7D1D1805A548F94DCDE4C31E1BE9E6.crt", bad);
    CHECK(write_file(file, tr_fetch1_root, sizeof tr_fetch1_root));   /* another certificate under the thumbprint's name */
    swprintf(file, MAX_PATH, L"%ls\\0F523A6B4E7D1D1805A548F94DCDE4C31E1BE9E6.crt", good);
    CHECK(write_file(file, tr_fetch0_root, sizeof tr_fetch0_root));
    swprintf(file, MAX_PATH, L"%ls\\1068BFBEA253BAE0E6E03F34E8C2F1CE2D764B57.crt", good);
    CHECK(write_file(file, tr_fetch1_root, sizeof tr_fetch1_root));
    /* a file whose thumbprint is not the listed one is not used; the thumbprint is not asked for again in this
     * process (review 101 F1: a negative cache per root), even from a RootDirUrl that has it */
    ch = chain_of(NULL, tr_fetch0_leaf, sizeof tr_fetch0_leaf, NULL, 0, NULL);
    if (ch) { CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN) && ch->rgpChain[0]->cElement == 1); CertFreeCertificateChain(ch); }
    set_hklm_value(autoupd, L"RootDirUrl", REG_SZ, good, (DWORD)(wcslen(good) + 1) * 2);
    ch = chain_of(NULL, tr_fetch0_leaf, sizeof tr_fetch0_leaf, NULL, 0, NULL);
    if (ch) { CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN) && ch->rgpChain[0]->cElement == 1); CertFreeCertificateChain(ch); }
    /* CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL: nothing fetched */
    ch = chain_of(NULL, tr_fetch1_leaf, sizeof tr_fetch1_leaf, NULL, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL);
    if (ch) { CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN) && ch->rgpChain[0]->cElement == 1); CertFreeCertificateChain(ch); }
    ch = chain_of(NULL, tr_fetch1_leaf, sizeof tr_fetch1_leaf, NULL, 0, NULL);
    if (ch) {
        CHECK(ch->rgpChain[0]->cElement == 2 && !(ch->TrustStatus.dwErrorStatus & (CERT_TRUST_IS_PARTIAL_CHAIN | CERT_TRUST_IS_UNTRUSTED_ROOT)));
        CHECK(ch->rgpChain[0]->cElement == 2 && ch->rgpChain[0]->rgpElement[1]->pCertContext->cbCertEncoded == sizeof tr_fetch1_root);
        CertFreeCertificateChain(ch);
    }
    /* now in hand: found again without a fetch */
    set_hklm_value(autoupd, L"RootDirUrl", 0, NULL, 0);
    ch = chain_of(NULL, tr_fetch1_leaf, sizeof tr_fetch1_leaf, NULL, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL);
    if (ch) { CHECK(ch->rgpChain[0]->cElement == 2 && !(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT)); CertFreeCertificateChain(ch); }
    /* an engine over a restricted root store does no automatic root update */
    HCERTSTORE none = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CERT_CHAIN_ENGINE_CONFIG cfg; memset(&cfg, 0, sizeof cfg); cfg.cbSize = sizeof cfg; cfg.hRestrictedRoot = none;
    HCERTCHAINENGINE eng = NULL;
    CHECK(CertCreateCertificateChainEngine(&cfg, &eng));
    extra = store_of(tr_idv_root, sizeof tr_idv_root);
    ch = chain_of(eng, tr_idv_inter, sizeof tr_idv_inter, extra, 0, szOID_PKIX_KP_CODE_SIGNING);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT); CertFreeCertificateChain(ch); }
    CertCloseStore(extra, 0); CertCloseStore(none, 0); CertFreeCertificateChainEngine(eng);
}
#ifndef CERT_CHAIN_TIMESTAMP_TIME
#define CERT_CHAIN_TIMESTAMP_TIME 0x200
#endif
static PCCERT_CHAIN_CONTEXT chain_at(HCERTCHAINENGINE eng, const BYTE *d, DWORD n, HCERTSTORE extra, DWORD flags, LPCSTR usage, const FILETIME *when, DWORD timeout)
{
    PCCERT_CONTEXT c = mk(d, n);
    /* CERT_CHAIN_PARA up to dwUrlRetrievalTimeout (mingw declares it only with CERT_CHAIN_PARA_HAS_EXTRA_FIELDS) */
    struct { CERT_CHAIN_PARA base; CERT_USAGE_MATCH RequestedIssuancePolicy; DWORD dwUrlRetrievalTimeout; } p;
    memset(&p, 0, sizeof p); p.base.cbSize = sizeof p; p.dwUrlRetrievalTimeout = timeout;
    LPSTR u = (LPSTR)usage;
    if (usage) { p.base.RequestedUsage.Usage.cUsageIdentifier = 1; p.base.RequestedUsage.Usage.rgpszUsageIdentifier = &u; }
    PCCERT_CHAIN_CONTEXT ch = NULL;
    CHECK(CertGetCertificateChain(eng, c, (FILETIME *)when, extra, &p.base, flags, NULL, &ch) && ch);
    CertFreeCertificateContext(c);
    return ch;
}
/* automatic root update over HTTP against tests/http_server.py (review 101 F1: the fetch had no total deadline; a
 * server that sends a byte now and then held the caller for as long as it liked, redirects were followed 30 times) */
static void test_auto_root_http(int port)
{
    static const WCHAR autoupd[] = L"Software\\Microsoft\\SystemCertificates\\AuthRoot\\AutoUpdate";
    WCHAR url[128], cwd[MAX_PATH], file[MAX_PATH + 64];
    /* a good fetch through the network path: the server serves the test's working directory under /files */
    GetCurrentDirectoryW(MAX_PATH, cwd);
    swprintf(file, MAX_PATH + 64, L"%ls\\1139A49E8484AAF2D90D985EC4741A65DD5D94E2.crt", cwd);
    CHECK(write_file(file, tr_fetch2_root, sizeof tr_fetch2_root));
    swprintf(url, 128, L"http://127.0.0.1:%d/files/", port);
    set_hklm_value(autoupd, L"RootDirUrl", REG_SZ, url, (DWORD)(wcslen(url) + 1) * 2);
    PCCERT_CHAIN_CONTEXT ch = chain_of(NULL, tr_fetch2_leaf, sizeof tr_fetch2_leaf, NULL, 0, NULL);
    if (ch) {
        CHECK(ch->rgpChain[0]->cElement == 2 && !(ch->TrustStatus.dwErrorStatus & (CERT_TRUST_IS_PARTIAL_CHAIN | CERT_TRUST_IS_UNTRUSTED_ROOT)));
        CertFreeCertificateChain(ch);
    }
    /* a redirect loop: given up after two redirects, quickly */
    swprintf(url, 128, L"http://127.0.0.1:%d/loop", port);
    set_hklm_value(autoupd, L"RootDirUrl", REG_SZ, url, (DWORD)(wcslen(url) + 1) * 2);
    ULONGLONG t0 = GetTickCount64();
    ch = chain_of(NULL, tr_fetch3_leaf, sizeof tr_fetch3_leaf, NULL, 0, NULL);
    if (ch) { CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN) && ch->rgpChain[0]->cElement == 1); CertFreeCertificateChain(ch); }
    CHECK(GetTickCount64() - t0 < 3000);
    /* a server that drips its answer: the chain returns within its URL retrieval timeout (1.5 s here) */
    swprintf(url, 128, L"http://127.0.0.1:%d/drip", port);
    set_hklm_value(autoupd, L"RootDirUrl", REG_SZ, url, (DWORD)(wcslen(url) + 1) * 2);
    t0 = GetTickCount64();
    ch = chain_at(NULL, tr_fetch4_leaf, sizeof tr_fetch4_leaf, NULL, 0, NULL, NULL, 1500);
    ULONGLONG took = GetTickCount64() - t0;
    if (ch) { CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN) && ch->rgpChain[0]->cElement == 1); CertFreeCertificateChain(ch); }
    CHECK(took >= 1000 && took < 4000);
    if (took >= 4000) printf("drip: %llu ms\n", took);
    /* the server timed out: no network attempt for a while, whatever the chain's timeout */
    t0 = GetTickCount64();
    ch = chain_at(NULL, tr_fetch4_leaf, sizeof tr_fetch4_leaf, NULL, 0, NULL, NULL, 15000);
    took = GetTickCount64() - t0;
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN); CertFreeCertificateChain(ch); }
    CHECK(took < 1000);
    set_hklm_value(autoupd, L"RootDirUrl", 0, NULL, 0);
}
static FILETIME ft_add(FILETIME f, LONGLONG secs)
{
    ULARGE_INTEGER u; u.LowPart = f.dwLowDateTime; u.HighPart = f.dwHighDateTime;
    u.QuadPart += (ULONGLONG)(secs * 10000000LL);
    FILETIME r = { u.LowPart, u.HighPart };
    return r;
}
static FILETIME ft_ymd(WORD y, WORD m, WORD d) { SYSTEMTIME st = { y, m, 0, d, 0, 0, 0, 0 }; FILETIME f; SystemTimeToFileTime(&st, &f); return f; }
/* a root's restrictions (review 101 F2/F3/F4/F10) */
static void test_root_rules(void)
{
    /* the properties of a root the program does not list, here an engine's exclusive root:
     * CERT_NOT_BEFORE_FILETIME_PROP_ID (126) with CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID (127), and
     * CERT_DISALLOWED_FILETIME_PROP_ID (104). Bug: none of them was enforced. */
    HCERTSTORE roots = store_of(tr_weak_root, sizeof tr_weak_root);
    PCCERT_CONTEXT rc = CertEnumCertificatesInStore(roots, NULL);
    CERT_CHAIN_ENGINE_CONFIG cfg; memset(&cfg, 0, sizeof cfg); cfg.cbSize = sizeof cfg; cfg.hExclusiveRoot = roots;
    HCERTCHAINENGINE eng = NULL;
    CHECK(CertCreateCertificateChainEngine(&cfg, &eng) && eng);
    PCCERT_CONTEXT leaf = mk(tr_weak_sha256, sizeof tr_weak_sha256);
    FILETIME nb = leaf->pCertInfo->NotBefore, t;
    CertFreeCertificateContext(leaf);
    CRYPT_DATA_BLOB b = { sizeof t, (BYTE *)&t };
    t = ft_add(nb, -86400);   /* the leaf was issued after the cut-off: not trusted, for all usages */
    CHECK(CertSetCertificateContextProperty(rc, 126, 0, &b));
    PCCERT_CHAIN_CONTEXT ch = chain_of(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, 0, NULL);
    if (ch) { CHECK(ch->rgpChain[0]->rgpElement[ch->rgpChain[0]->cElement - 1]->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_VALID_FOR_USAGE); CertFreeCertificateChain(ch); }
    t = ft_add(nb, 86400);    /* issued before it: fine */
    CHECK(CertSetCertificateContextProperty(rc, 126, 0, &b));
    ch = chain_of(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, 0, NULL);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus == 0); CertFreeCertificateChain(ch); }
    /* with 127 = code signing the cut-off applies to code signing chains only */
    t = ft_add(nb, -86400);
    CHECK(CertSetCertificateContextProperty(rc, 126, 0, &b));
    static const BYTE cs_eku[] = { 0x30,0x0a,0x06,0x08,0x2b,0x06,0x01,0x05,0x05,0x07,0x03,0x03 };
    CRYPT_DATA_BLOB eb = { sizeof cs_eku, (BYTE *)cs_eku };
    CHECK(CertSetCertificateContextProperty(rc, 127, 0, &eb));
    ch = chain_of(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, 0, szOID_PKIX_KP_SERVER_AUTH);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus == 0); CertFreeCertificateChain(ch); }
    /* a chain that asks for no usage asks for all: the cut-off applies (re-check R5: it did not) */
    ch = chain_of(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, 0, NULL);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_VALID_FOR_USAGE); CertFreeCertificateChain(ch); }
    ch = chain_of(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, 0, szOID_PKIX_KP_CODE_SIGNING);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_VALID_FOR_USAGE); CertFreeCertificateChain(ch); }
    CHECK(CertSetCertificateContextProperty(rc, 126, 0, NULL) && CertSetCertificateContextProperty(rc, 127, 0, NULL));
    /* disabled a day after the leaf was issued: anchors only a chain judged at a timestamp before the date */
    t = ft_add(nb, 86400);
    CHECK(CertSetCertificateContextProperty(rc, 104, 0, &b));
    ch = chain_of(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, 0, NULL);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT); CertFreeCertificateChain(ch); }
    FILETIME at = ft_add(nb, 3600);
    ch = chain_at(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, CERT_CHAIN_TIMESTAMP_TIME, NULL, &at, 0);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus == 0); CertFreeCertificateChain(ch); }
    ch = chain_at(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, 0, NULL, &at, 0);   /* a past time is not a timestamp */
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT); CertFreeCertificateChain(ch); }
    at = ft_add(nb, 2 * 86400);
    ch = chain_at(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, CERT_CHAIN_TIMESTAMP_TIME, NULL, &at, 0);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT); CertFreeCertificateChain(ch); }
    /* disabled before the leaf was issued: a timestamp before the date cannot be right */
    t = ft_add(nb, -86400); at = ft_add(nb, -2 * 86400);
    CHECK(CertSetCertificateContextProperty(rc, 104, 0, &b));
    ch = chain_at(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, CERT_CHAIN_TIMESTAMP_TIME, NULL, &at, 0);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT); CertFreeCertificateChain(ch); }
    CertFreeCertificateContext(rc);
    CertFreeCertificateChainEngine(eng);
    CertCloseStore(roots, 0);

    /* a root of the program that Microsoft disabled on 2023-02-01, in hand: not an anchor at a past time that is
     * no timestamp, and not installed into AuthRoot for it (review 101 F4: persistence followed the caller's pTime) */
    HCERTSTORE extra = store_of(tr_disabled_root, sizeof tr_disabled_root);
    FILETIME y2022 = ft_ymd(2022, 6, 1), y2024 = ft_ymd(2024, 6, 1);
    ch = chain_at(NULL, tr_disabled_root, sizeof tr_disabled_root, extra, 0, szOID_PKIX_KP_CODE_SIGNING, &y2022, 0);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT); CertFreeCertificateChain(ch); }
    ch = chain_at(NULL, tr_disabled_root, sizeof tr_disabled_root, extra, CERT_CHAIN_TIMESTAMP_TIME, szOID_PKIX_KP_CODE_SIGNING, &y2022, 0);
    if (ch) { CHECK(!(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT)); CertFreeCertificateChain(ch); }
    ch = chain_at(NULL, tr_disabled_root, sizeof tr_disabled_root, extra, CERT_CHAIN_TIMESTAMP_TIME, szOID_PKIX_KP_CODE_SIGNING, &y2024, 0);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT); CertFreeCertificateChain(ch); }
    CertCloseStore(extra, 0);
    HCERTSTORE ar = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"AuthRoot");
    CHECK(ar != NULL);
    BYTE dsha1[20] = { 0x01,0x68,0x97,0xE1,0xA0,0xB8,0xF2,0xC3,0xB1,0x34,0x66,0x5C,0x20,0xA7,0x27,0xB7,0xA1,0x58,0xE2,0x8F };
    CRYPT_HASH_BLOB hb = { 20, dsha1 };
    PCCERT_CONTEXT x = ar ? CertFindCertificateInStore(ar, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL) : NULL;
    CHECK(x == NULL);
    if (x) CertFreeCertificateContext(x);

    /* the list stays the authority for a root installed earlier (review 101 F4): the AuthRoot copy of Microsoft
     * Identity Verification Root 2020 says server authentication too (a stale property), the list says code signing
     * and time stamping only; and with CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE and the root in hand as well */
    BYTE isha1[20] = { 0xF4,0x00,0x42,0xE2,0xE5,0xF7,0xE8,0xEF,0x81,0x89,0xFE,0xD1,0x55,0x19,0xAE,0xCE,0x42,0xC3,0xBF,0xA2 };
    hb.pbData = isha1;
    x = ar ? CertFindCertificateInStore(ar, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL) : NULL;
    CHECK(x != NULL);
    static const BYTE wide_eku[] = { 0x30,0x14,0x06,0x08,0x2b,0x06,0x01,0x05,0x05,0x07,0x03,0x01,0x06,0x08,0x2b,0x06,0x01,0x05,0x05,0x07,0x03,0x03 };
    CRYPT_DATA_BLOB wb = { sizeof wide_eku, (BYTE *)wide_eku };
    if (x) { CHECK(CertSetCertificateContextProperty(x, CERT_ENHKEY_USAGE_PROP_ID, 0, &wb)); CertFreeCertificateContext(x); }
    ch = chain_of(NULL, tr_idv_inter, sizeof tr_idv_inter, NULL, 0, szOID_PKIX_KP_SERVER_AUTH);
    if (ch) { CHECK(ch->rgpChain[0]->cElement == 2 && (ch->rgpChain[0]->rgpElement[1]->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_VALID_FOR_USAGE)); CertFreeCertificateChain(ch); }
    extra = store_of(tr_idv_root, sizeof tr_idv_root);
    ch = chain_of(NULL, tr_idv_inter, sizeof tr_idv_inter, extra, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, szOID_PKIX_KP_SERVER_AUTH);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_VALID_FOR_USAGE); CertFreeCertificateChain(ch); }
    ch = chain_of(NULL, tr_idv_inter, sizeof tr_idv_inter, extra, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, szOID_PKIX_KP_CODE_SIGNING);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus == 0); CertFreeCertificateChain(ch); }
    CertCloseStore(extra, 0);
    if (ar) CertCloseStore(ar, 0);

    /* review 101 F10: a certificate whose CERT_SHA1_HASH_PROP_ID a program set to a listed thumbprint is not that root */
    extra = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    PCCERT_CONTEXT fake = NULL;
    CHECK(CertAddEncodedCertificateToStore(extra, X509_ASN_ENCODING, tr_weak_root, sizeof tr_weak_root, CERT_STORE_ADD_NEW, &fake));
    CRYPT_DATA_BLOB sb = { 20, isha1 };
    if (fake) {
        CHECK(CertSetCertificateContextProperty(fake, CERT_SHA1_HASH_PROP_ID, 0, &sb));
        CERT_CHAIN_PARA p; memset(&p, 0, sizeof p); p.cbSize = sizeof p;
        ch = NULL;
        CHECK(CertGetCertificateChain(NULL, fake, NULL, extra, &p, 0, NULL, &ch) && ch);
        if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT); CertFreeCertificateChain(ch); }
        /* re-check R2: nor is one that claims a Microsoft root's thumbprint a Microsoft root */
        static BYTE msra[20] = { 0xA4,0x34,0x89,0x15,0x9A,0x52,0x0F,0x0D,0x93,0xD0,0x32,0xCC,0xAF,0x37,0xE7,0xFE,0x20,0xA8,0xB4,0x19 };
        CRYPT_DATA_BLOB mb = { 20, msra };
        CHECK(CertSetCertificateContextProperty(fake, CERT_SHA1_HASH_PROP_ID, 0, &mb));
        ch = NULL;
        CHECK(CertGetCertificateChain(NULL, fake, NULL, extra, &p, 0, NULL, &ch) && ch);
        if (ch) { CHECK(policy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, ch, 0, NULL, NULL) == (DWORD)CERT_E_UNTRUSTEDROOT); CertFreeCertificateChain(ch); }
        CertFreeCertificateContext(fake);
    }
    CertCloseStore(extra, 0);

    /* Microsoft's disallowed list with real listed certificates (review 101 F5: the entries are MD5 hashes of the
     * public key; nothing matched before). Both are MD5-signed under Microsoft Root Authority: Microsoft's own roots
     * are not "third party" for the MD5 rule (review 101 F7), so the signature is not weak. */
    const BYTE *mel[2] = { tr_mel1, tr_mel2 }; DWORD meln[2] = { sizeof tr_mel1, sizeof tr_mel2 };
    for (int i = 0; i < 2; i++) {
        ch = chain_of(NULL, mel[i], meln[i], NULL, 0, szOID_PKIX_KP_CODE_SIGNING);
        if (ch) {
            DWORD e0 = ch->rgpChain[0]->rgpElement[0]->TrustStatus.dwErrorStatus;
            CHECK(ch->rgpChain[0]->cElement == 2 && (e0 & CERT_TRUST_IS_EXPLICIT_DISTRUST) && !(e0 & CERT_TRUST_HAS_WEAK_SIGNATURE));
            CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, NULL) == (DWORD)TRUST_E_EXPLICIT_DISTRUST);
            CertFreeCertificateChain(ch);
        }
    }
}
static HCERTCHAINENGINE weak_engine(void)
{
    HCERTSTORE roots = store_of(tr_weak_root, sizeof tr_weak_root);
    CERT_CHAIN_ENGINE_CONFIG cfg; memset(&cfg, 0, sizeof cfg);
    cfg.cbSize = sizeof cfg; cfg.hExclusiveRoot = roots;
    HCERTCHAINENGINE e = NULL;
    CHECK(CertCreateCertificateChainEngine(&cfg, &e) && e);
    CertCloseStore(roots, 0);
    return e;
}
static void test_weak_signatures(void)
{
    static const WCHAR cfgkey[] = L"Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CertDllCreateCertificateChainEngine\\Config\\Default";
    HCERTCHAINENGINE eng = weak_engine();
    PCCERT_CHAIN_CONTEXT ch = chain_of(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, 0, NULL);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus == 0); CertFreeCertificateChain(ch); }
    /* MD5 below a root outside the Microsoft Root Program stays valid by default (Windows' "third party" rule) */
    ch = chain_of(eng, tr_weak_md5, sizeof tr_weak_md5, NULL, 0, NULL);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus == 0); CertFreeCertificateChain(ch); }
    /* WeakMd5AllFlags = ENABLE_WEAK_SETTINGS | DISABLE_ALL_EKU_WEAK: MD5 is weak below every root */
    DWORD v = 0x80010000;
    set_hklm_value(cfgkey, L"WeakMd5AllFlags", REG_DWORD, &v, sizeof v);
    ch = chain_of(eng, tr_weak_md5, sizeof tr_weak_md5, NULL, 0, NULL);
    if (ch) {
        DWORD e0 = ch->rgpChain[0]->rgpElement[0]->TrustStatus.dwErrorStatus;
        CHECK((e0 & (CERT_TRUST_IS_NOT_SIGNATURE_VALID | CERT_TRUST_HAS_WEAK_SIGNATURE)) == (CERT_TRUST_IS_NOT_SIGNATURE_VALID | CERT_TRUST_HAS_WEAK_SIGNATURE));
        CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_HAS_WEAK_SIGNATURE);
        CHECK(!(ch->rgpChain[0]->rgpElement[1]->TrustStatus.dwErrorStatus & CERT_TRUST_HAS_WEAK_SIGNATURE));   /* the root's own signature does not count */
        LONG el = -2;
        CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, &el) == (DWORD)TRUST_E_CERT_SIGNATURE && el == 0);
        CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, CERT_CHAIN_POLICY_IGNORE_WEAK_SIGNATURE_FLAG, NULL, NULL) == 0);
        CertFreeCertificateChain(ch);
    }
    /* without ENABLE_WEAK_SETTINGS the value is ignored */
    v = 0x00010000;
    set_hklm_value(cfgkey, L"WeakMd5AllFlags", REG_DWORD, &v, sizeof v);
    ch = chain_of(eng, tr_weak_md5, sizeof tr_weak_md5, NULL, 0, NULL);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus == 0); CertFreeCertificateChain(ch); }
    /* code signing only: a server authentication chain is not affected */
    v = 0x80400000;
    set_hklm_value(cfgkey, L"WeakMd5AllFlags", REG_DWORD, &v, sizeof v);
    ch = chain_of(eng, tr_weak_md5, sizeof tr_weak_md5, NULL, 0, szOID_PKIX_KP_SERVER_AUTH);
    if (ch) { CHECK(!(ch->TrustStatus.dwErrorStatus & CERT_TRUST_HAS_WEAK_SIGNATURE)); CertFreeCertificateChain(ch); }
    ch = chain_of(eng, tr_weak_md5, sizeof tr_weak_md5, NULL, 0, szOID_PKIX_KP_CODE_SIGNING);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus & CERT_TRUST_HAS_WEAK_SIGNATURE); CertFreeCertificateChain(ch); }
    set_hklm_value(cfgkey, L"WeakMd5AllFlags", 0, NULL, 0);
    ch = chain_of(eng, tr_weak_md5, sizeof tr_weak_md5, NULL, 0, NULL);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus == 0); CertFreeCertificateChain(ch); }
    /* MD4 with CERT_CHAIN_DISABLE_MD2_MD4: weak, whatever the root */
    ch = chain_of(eng, tr_weak_md4, sizeof tr_weak_md4, NULL, CERT_CHAIN_DISABLE_MD2_MD4, NULL);
    if (ch) { CHECK(ch->rgpChain[0]->rgpElement[0]->TrustStatus.dwErrorStatus & CERT_TRUST_HAS_WEAK_SIGNATURE); CertFreeCertificateChain(ch); }
    ch = chain_of(eng, tr_weak_sha256, sizeof tr_weak_sha256, NULL, CERT_CHAIN_DISABLE_MD2_MD4, NULL);
    if (ch) { CHECK(ch->TrustStatus.dwErrorStatus == 0); CertFreeCertificateChain(ch); }

    /* Microsoft's disallowed list (disallowedcert.stl) names certificates by CERT_SIGNATURE_HASH_PROP_ID.
     * Bug: a new prefix's Disallowed store was empty and nothing else was consulted. No certificate of the
     * list is at hand, so the property is set to one of its entries. */
    HCERTSTORE s = store_of(tr_weak_sha256, sizeof tr_weak_sha256);
    PCCERT_CONTEXT c = CertEnumCertificatesInStore(s, NULL);
    static const BYTE listed[16] = { 0x25,0xFB,0x7A,0x5D,0x86,0xF7,0x2F,0x5E,0x67,0x28,0x8F,0x79,0x73,0x05,0xFE,0x94 };
    CRYPT_DATA_BLOB lb = { sizeof listed, (BYTE *)listed };
    CHECK(c && CertSetCertificateContextProperty(c, CERT_SIGNATURE_HASH_PROP_ID, 0, &lb));
    CERT_CHAIN_PARA p; memset(&p, 0, sizeof p); p.cbSize = sizeof p;
    ch = NULL;
    CHECK(c && CertGetCertificateChain(eng, c, NULL, NULL, &p, 0, NULL, &ch) && ch);
    if (ch) {
        CHECK((ch->rgpChain[0]->rgpElement[0]->TrustStatus.dwErrorStatus & CERT_TRUST_IS_EXPLICIT_DISTRUST) && !(ch->rgpChain[0]->rgpElement[1]->TrustStatus.dwErrorStatus & CERT_TRUST_IS_EXPLICIT_DISTRUST));
        CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, NULL) == (DWORD)TRUST_E_EXPLICIT_DISTRUST);
        CertFreeCertificateChain(ch);
    }
    if (c) CertFreeCertificateContext(c);
    CertCloseStore(s, 0);
    CertFreeCertificateChainEngine(eng);
}

static void test_find_chain(void)
{
    /* certificates with a key provider info in a store: CertFindChainInStore by issuer */
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    PCCERT_CONTEXT in = NULL;
    CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, fx_inter_der, sizeof fx_inter_der, CERT_STORE_ADD_NEW, NULL);
    CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, fx_leaf_der, sizeof fx_leaf_der, CERT_STORE_ADD_NEW, &in);
    WCHAR cont[] = L"nokey";
    CRYPT_KEY_PROV_INFO kpi = { cont, NULL, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    CertSetCertificateContextProperty(in, CERT_KEY_PROV_INFO_PROP_ID, 0, &kpi);
    PCCERT_CONTEXT inter = mk(fx_inter_der, sizeof fx_inter_der), root = mk(fx_root_der, sizeof fx_root_der);
    CERT_CHAIN_FIND_BY_ISSUER_PARA fp; memset(&fp, 0, sizeof fp);
    fp.cbSize = sizeof fp; fp.pszUsageIdentifier = szOID_PKIX_KP_CLIENT_AUTH; fp.cIssuer = 1; fp.rgIssuer = &root->pCertInfo->Subject;
    int calls = 0; fp.pfnFindCallback = accept_all; fp.pvFindArg = &calls;
    DWORD ci = 9, ei = 9; fp.pdwIssuerChainIndex = &ci; fp.pdwIssuerElementIndex = &ei;
    PCCERT_CHAIN_CONTEXT ch = CertFindChainInStore(s, X509_ASN_ENCODING, 0, CERT_CHAIN_FIND_BY_ISSUER, &fp, NULL);
    CHECK(ch && ch->rgpChain[0]->rgpElement[0]->pCertContext->cbCertEncoded == sizeof fx_leaf_der && calls == 1 && ci == 0 && ei == 1);
    CHECKERR(CertFindChainInStore(s, X509_ASN_ENCODING, 0, CERT_CHAIN_FIND_BY_ISSUER, &fp, ch), CRYPT_E_NOT_FOUND);   /* only one; prev freed */
    fp.rgIssuer = &in->pCertInfo->Subject;   /* nobody issued by the leaf */
    CHECKERR(CertFindChainInStore(s, X509_ASN_ENCODING, 0, CERT_CHAIN_FIND_BY_ISSUER, &fp, NULL), CRYPT_E_NOT_FOUND);
    fp.cIssuer = 0; fp.pszUsageIdentifier = szOID_PKIX_KP_CODE_SIGNING;   /* wrong usage */
    CHECKERR(CertFindChainInStore(s, X509_ASN_ENCODING, 0, CERT_CHAIN_FIND_BY_ISSUER, &fp, NULL), CRYPT_E_NOT_FOUND);
    CHECKERR(CertFindChainInStore(s, X509_ASN_ENCODING, 0, 7, &fp, NULL), E_INVALIDARG);
    CHECKERR(CertFindChainInStore(s, X509_ASN_ENCODING, 0, CERT_CHAIN_FIND_BY_ISSUER, NULL, NULL), E_INVALIDARG);
    CertFreeCertificateContext(in); CertFreeCertificateContext(inter); CertFreeCertificateContext(root);
    CertCloseStore(s, 0);
}

/* ================================================================== private keys: CryptoAPI containers, NCrypt, certificates, PFX */
static void rev(BYTE *d, DWORD n) { for (DWORD i = 0; i < n / 2; i++) { BYTE t = d[i]; d[i] = d[n - 1 - i]; d[n - 1 - i] = t; } }
/* the PROV_RSA_FULL providers have no SHA-256 (Microsoft's CSP algorithm tables; Wine rsaenh.c test_hmac_info; Titania
 * since eb94eac9): the RSA AES provider opens the same key container, as .NET does for such keys */
static HCRYPTPROV aes_twin(HCRYPTPROV p)
{
    char c[256]; DWORD cl = sizeof c; HCRYPTPROV a = 0;
    if (!CryptGetProvParam(p, PP_CONTAINER, (BYTE *)c, &cl, 0) || !CryptAcquireContextA(&a, c, NULL, PROV_RSA_AES, 0)) return 0;
    return a;
}
static void test_capi_rsa(void)
{
    HCRYPTPROV p = 0, v = 0;
    const WCHAR *cont = L"titania-capi-test";
    CryptAcquireContextW(&p, cont, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
    CHECKERR(CryptAcquireContextW(&p, cont, NULL, PROV_RSA_FULL, 0), NTE_BAD_KEYSET);   /* no such container */
    CHECK(CryptAcquireContextW(&p, cont, NULL, PROV_RSA_FULL, CRYPT_NEWKEYSET) && p);
    HCRYPTPROV p2 = 0;
    CHECKERR(CryptAcquireContextW(&p2, cont, NULL, PROV_RSA_FULL, CRYPT_NEWKEYSET), NTE_EXISTS);
    CHECKERR(CryptAcquireContextW(&p2, cont, NULL, PROV_RSA_FULL, 0x1000000), NTE_BAD_FLAGS);
    CHECKERR(CryptAcquireContextW(&p2, cont, NULL, 0, 0), NTE_BAD_PROV_TYPE);
    CHECKERR(CryptAcquireContextW(&p2, cont, L"No Such Provider", PROV_RSA_FULL, 0), NTE_KEYSET_NOT_DEF);
    /* VERIFYCONTEXT wins over NEWKEYSET (golden advapi.CryptAcquireContextW.verify_and_new: TRUE) */
    CHECK(CryptAcquireContextW(&p2, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_NEWKEYSET) && p2);
    if (p2) CryptReleaseContext(p2, 0);
    CHECKERR(CryptAcquireContextW(NULL, cont, NULL, PROV_RSA_FULL, 0), ERROR_INVALID_PARAMETER);
    char name[128]; DWORD nl = sizeof name;
    CHECK(CryptGetProvParam(p, PP_CONTAINER, (BYTE *)name, &nl, 0) && !strcmp(name, "titania-capi-test"));
    nl = sizeof name;
    CHECK(CryptGetProvParam(p, PP_UNIQUE_CONTAINER, (BYTE *)name, &nl, 0) &&
          (strchr(name, '_') != NULL || !strcmp(name, "titania-capi-test")));
    nl = sizeof name;   /* PP_CHANGE_PASSWORD is no query (bug: "titania") */
    CHECKERR(CryptGetProvParam(p, 7, (BYTE *)name, &nl, 0), NTE_BAD_TYPE);
    /* algorithms */
    PROV_ENUMALGS ea; DWORD el = sizeof ea; int nalg = 0, have_rsa = 0;
    for (DWORD f = CRYPT_FIRST; CryptGetProvParam(p, PP_ENUMALGS, (BYTE *)&ea, &el, f); f = 0, el = sizeof ea) { nalg++; if (ea.aiAlgid == CALG_RSA_SIGN) have_rsa = 1; }
    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && nalg >= 10 && have_rsa);
    PROV_ENUMALGS_EX ex; el = sizeof ex;
    CHECK(CryptGetProvParam(p, PP_ENUMALGS_EX, (BYTE *)&ex, &el, CRYPT_FIRST) && ex.dwNameLen > 1);
    /* bug: some long names overran szLongName[40] and had no NUL */
    int names_ok = 1;
    for (DWORD f = CRYPT_FIRST; el = sizeof ex, CryptGetProvParam(p, PP_ENUMALGS_EX, (BYTE *)&ex, &el, f); f = 0)
        if (ex.dwLongNameLen > sizeof ex.szLongName || strlen(ex.szLongName) + 1 != ex.dwLongNameLen || strlen(ex.szName) + 1 != ex.dwNameLen) names_ok = 0;
    CHECK(names_ok && GetLastError() == ERROR_NO_MORE_ITEMS);
    /* keys: none yet; generate a signature key */
    HCRYPTKEY k = 0, uk = 0;
    CHECKERR(CryptGetUserKey(p, AT_SIGNATURE, &uk), NTE_NO_KEY);
    CHECKERR(CryptGetUserKey(p, 7, &uk), NTE_BAD_KEY);
    CHECKERR(CryptGenKey(p, AT_SIGNATURE, (100u << 16), &k), NTE_BAD_FLAGS);   /* 100 bits */
    CHECK(CryptGenKey(p, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &k) && k);
    DWORD v32 = 0, l32 = 4;
    CHECK(CryptGetKeyParam(k, KP_ALGID, (BYTE *)&v32, &l32, 0) && v32 == CALG_RSA_SIGN);
    l32 = 4; CHECK(CryptGetKeyParam(k, KP_KEYLEN, (BYTE *)&v32, &l32, 0) && v32 == 1024);
    BYTE pub[1024], pub2[1024], priv[2048]; DWORD publ = sizeof pub, publ2 = sizeof pub2, privl = sizeof priv;
    CHECK(CryptExportKey(k, 0, PUBLICKEYBLOB, 0, pub, &publ) && publ == 20 + 128 && pub[0] == PUBLICKEYBLOB);
    CHECK(CryptExportKey(k, 0, PRIVATEKEYBLOB, 0, priv, &privl) && privl == 20 + 128 * 2 + 64 * 5);
    DWORD small = 10;
    CHECKERR(CryptExportKey(k, 0, PUBLICKEYBLOB, 0, pub2, &small), ERROR_MORE_DATA);
    CHECK(small == publ);
    CHECKERR(CryptExportKey(k, 0, 99, 0, pub2, &publ2), NTE_BAD_TYPE);
    /* sign with the container key, verify with the exported public key in another provider */
    HCRYPTHASH h = 0; BYTE sig[512]; DWORD sl = sizeof sig;
    CHECKERR(CryptCreateHash(p, CALG_SHA_256, 0, 0, &h), NTE_BAD_ALGID);   /* see aes_twin */
    CHECK(CryptCreateHash(p, CALG_SHA1, 0, 0, &h) && CryptHashData(h, (const BYTE *)"abc", 3, 0));
    CHECKERR(CryptSignHashW(h, AT_KEYEXCHANGE, NULL, 0, sig, &sl), NTE_NO_KEY);   /* no exchange key */
    CHECKERR(CryptSignHashW(h, AT_SIGNATURE, NULL, 0x100, sig, &sl), NTE_BAD_FLAGS);
    sl = 0; CHECK(CryptSignHashW(h, AT_SIGNATURE, NULL, 0, NULL, &sl) && sl == 128);
    sl = 16; CHECKERR(CryptSignHashW(h, AT_SIGNATURE, NULL, 0, sig, &sl), ERROR_MORE_DATA);
    sl = sizeof sig; CHECK(CryptSignHashW(h, AT_SIGNATURE, NULL, 0, sig, &sl) && sl == 128);
    BYTE sigA[512]; DWORD slA = sizeof sigA;
    CHECK(CryptSignHashA(h, AT_SIGNATURE, NULL, 0, sigA, &slA) && slA == sl && !memcmp(sig, sigA, sl));   /* PKCS#1 v1.5 is deterministic */
    CHECK(CryptAcquireContextW(&v, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    HCRYPTKEY pk = 0;
    CHECK(CryptImportKey(v, pub, publ, 0, 0, &pk));
    CHECK(CryptVerifySignatureW(h, sig, sl, pk, NULL, 0));
    sig[5] ^= 1;
    CHECKERR(CryptVerifySignatureW(h, sig, sl, pk, NULL, 0), NTE_BAD_SIGNATURE);
    CHECKERR(CryptVerifySignatureA(h, sig, sl - 1, pk, NULL, 0), NTE_BAD_SIGNATURE);
    CHECKERR(CryptVerifySignatureW(h, sig, sl, 0, NULL, 0), ERROR_INVALID_PARAMETER);
    CryptDestroyHash(h);
    /* a non-exportable key */
    HCRYPTKEY kx = 0; DWORD tl = sizeof priv;
    CHECK(CryptGenKey(p, AT_KEYEXCHANGE, 1024u << 16, &kx));
    CHECKERR(CryptExportKey(kx, 0, PRIVATEKEYBLOB, 0, priv + 1024, &tl), NTE_BAD_KEY_STATE);
    /* RSA encryption and SIMPLEBLOB wrapping of a session key */
    BYTE buf[256] = "session data"; DWORD dl = 12;
    CHECK(CryptEncrypt(kx, 0, TRUE, 0, buf, &dl, sizeof buf) && dl == 128);
    CHECK(CryptDecrypt(kx, 0, TRUE, 0, buf, &dl) && dl == 12 && !memcmp(buf, "session data", 12));
    dl = 200;
    CHECKERR(CryptEncrypt(kx, 0, TRUE, 0, buf, &dl, sizeof buf), NTE_BAD_LEN);
    HCRYPTKEY aes = 0, aes2 = 0;
    CHECK(CryptGenKey(p, CALG_AES_256, CRYPT_EXPORTABLE, &aes));
    BYTE sb[512]; DWORD sbl = sizeof sb;
    CHECK(CryptExportKey(aes, kx, SIMPLEBLOB, 0, sb, &sbl) && sbl == 12 + 128 && sb[0] == SIMPLEBLOB && *(DWORD *)(sb + 4) == CALG_AES_256);
    CHECK(CryptImportKey(p, sb, sbl, kx, 0, &aes2));
    BYTE c1[32] = "0123456789abcdef", c2[32] = "0123456789abcdef"; DWORD l1 = 16, l2 = 16;
    CHECK(CryptEncrypt(aes, 0, TRUE, 0, c1, &l1, 32) && CryptEncrypt(aes2, 0, TRUE, 0, c2, &l2, 32) && l1 == l2 && !memcmp(c1, c2, l1));
    CHECKERR(CryptExportKey(aes, 0, SIMPLEBLOB, 0, sb, &sbl), NTE_NO_KEY);
    CryptDestroyKey(aes); CryptDestroyKey(aes2);
    HCRYPTKEY dupk = 0;
    CHECK(CryptDuplicateKey(kx, NULL, 0, &dupk) && dupk);
    CryptDestroyKey(dupk);
    CryptDestroyKey(kx); CryptDestroyKey(k); CryptDestroyKey(pk);
    /* the keys persist: reopen the container */
    CHECK(CryptReleaseContext(p, 0));
    CHECK(CryptAcquireContextW(&p, cont, NULL, PROV_RSA_FULL, 0));
    CHECK(CryptGetUserKey(p, AT_SIGNATURE, &uk) && uk);
    publ2 = sizeof pub2;
    CHECK(CryptExportKey(uk, 0, PUBLICKEYBLOB, 0, pub2, &publ2) && publ2 == publ && !memcmp(pub, pub2, publ));
    CryptDestroyKey(uk);
    /* a known answer: the fixture's RSA key, imported as PRIVATEKEYBLOB, signs "abc" as OpenSSL did */
    BYTE *kb = NULL; DWORD kbl = 0;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, PKCS_RSA_PRIVATE_KEY, fx_leaf_rsa, sizeof fx_leaf_rsa, CRYPT_DECODE_ALLOC_FLAG, NULL, &kb, &kbl));
    HCRYPTKEY ik = 0;
    HCRYPTPROV pa = aes_twin(p);
    CHECK(pa && kb && CryptImportKey(pa, kb, kbl, 0, CRYPT_EXPORTABLE, &ik));
    LocalFree(kb);
    CHECK(CryptCreateHash(pa, CALG_SHA_256, 0, 0, &h) && CryptHashData(h, (const BYTE *)"abc", 3, 0));
    sl = sizeof sig;
    CHECK(CryptSignHashW(h, AT_KEYEXCHANGE, NULL, 0, sig, &sl) && sl == sizeof fx_leaf_sig);
    rev(sig, sl);
    CHECK(!memcmp(sig, fx_leaf_sig, sl));
    /* and the certificate's public key verifies it */
    PCCERT_CONTEXT leaf = mk(fx_leaf_der, sizeof fx_leaf_der);
    HCRYPTKEY ck = 0;
    CHECK(CryptImportPublicKeyInfo(v, X509_ASN_ENCODING, &leaf->pCertInfo->SubjectPublicKeyInfo, &ck));
    rev(sig, sl);
    CHECK(CryptVerifySignatureW(h, sig, sl, ck, NULL, 0));
    DWORD alg = 0, al = sizeof alg;
    CHECK(CryptGetKeyParam(ck, KP_ALGID, (BYTE *)&alg, &al, 0) && alg == CALG_RSA_KEYX);
    CHECKERR(CryptImportPublicKeyInfo(v, 0, &leaf->pCertInfo->SubjectPublicKeyInfo, &ck), ERROR_FILE_NOT_FOUND);
    CryptDestroyKey(ck); CryptDestroyHash(h); CryptDestroyKey(ik);
    if (pa) CryptReleaseContext(pa, 0);
    CertFreeCertificateContext(leaf);
    /* CryptSetProvParam */
    CHECK(CryptSetProvParam(0, PP_CLIENT_HWND, (const BYTE *)&p, 0));   /* no handle needed */
    CHECK(CryptSetProvParam(p, PP_KEYEXCHANGE_PIN, (const BYTE *)"1234", 0));
    CHECKERR(CryptSetProvParam(p, 999, (const BYTE *)"x", 0), NTE_BAD_TYPE);
    CHECKERR(CryptSetProvParam(0, PP_KEYEXCHANGE_PIN, (const BYTE *)"1234", 0), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptSetProvParam(p, PP_KEYSET_SEC_DESCR, NULL, 0), ERROR_INVALID_PARAMETER);
    CHECK(CryptSetProvParam(p, PP_DELETEKEY, NULL, 0));
    CHECKERR(CryptGetUserKey(p, AT_SIGNATURE, &uk), NTE_NO_KEY);
    CHECKERR(CryptReleaseContext(p, 1), NTE_BAD_FLAGS);   /* released all the same */
    CHECK(CryptReleaseContext(v, 0));
    CHECKERR(CryptReleaseContext(0, 0), ERROR_INVALID_PARAMETER);
    CHECK(CryptAcquireContextW(&p, cont, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET) && p == 0);
    CHECKERR(CryptAcquireContextW(&p, cont, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET), NTE_BAD_KEYSET);

    /* the default (user name) container, the usual "open, else create" sequence, A and machine variants */
    CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
    CHECKERR(CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, 0), NTE_BAD_KEYSET);
    CHECK(CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_NEWKEYSET) && p && CryptReleaseContext(p, 0));
    CHECK(CryptAcquireContextA(&p, "", MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, 0) && p && CryptReleaseContext(p, 0));
    CHECK(CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET) && !p);
    CryptAcquireContextW(&p, cont, NULL, PROV_RSA_FULL, CRYPT_MACHINE_KEYSET | CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&p, cont, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_MACHINE_KEYSET | CRYPT_NEWKEYSET | CRYPT_SILENT) && p && CryptReleaseContext(p, 0));
    CHECKERR(CryptAcquireContextW(&p, cont, NULL, PROV_RSA_FULL, 0), NTE_BAD_KEYSET);   /* a machine container is not the user's */
    CHECK(CryptAcquireContextW(&p, cont, NULL, PROV_RSA_FULL, CRYPT_MACHINE_KEYSET | CRYPT_DELETEKEYSET) && !p);

    /* cryptsp.dll (Windows 7+) is where the CryptoAPI lives; programs load it by name (bug: not a builtin,
     * so LoadLibrary failed and GetProcAddress-based callers reported "CryptAcquireContext failed") */
    HMODULE sp = LoadLibraryA("cryptsp.dll");
    CHECK(sp != NULL);
    if (sp) {
        typedef BOOL (WINAPI *acq_t)(HCRYPTPROV *, const WCHAR *, const WCHAR *, DWORD, DWORD);
        typedef BOOL (WINAPI *gr_t)(HCRYPTPROV, DWORD, BYTE *);
        acq_t acq = (acq_t)GetProcAddress(sp, "CryptAcquireContextW");
        gr_t gr = (gr_t)GetProcAddress(sp, "CryptGenRandom");
        BYTE rnd[16] = { 0 }, zero[16] = { 0 };
        CHECK(acq && gr && acq(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT) && p);
        CHECK(gr && p && gr(p, sizeof rnd, rnd) && memcmp(rnd, zero, sizeof rnd));
        if (p) CryptReleaseContext(p, 0);
        CHECK(!GetProcAddress(sp, "NoSuchCryptFunction") && GetLastError() == ERROR_PROC_NOT_FOUND);
        FreeLibrary(sp);
    }
    HMODULE cb = LoadLibraryA("cryptbase.dll");
    typedef BOOLEAN (WINAPI *rtlgenrandom_fn)(void *, ULONG);
    rtlgenrandom_fn rgr = cb ? (rtlgenrandom_fn)GetProcAddress(cb, "SystemFunction036") : NULL;
    CHECK(rgr != NULL);
    if (rgr) {   /* RtlGenRandom: random bytes (not 32 zeros), a length of 0 is TRUE and writes nothing */
        BYTE r[32] = { 0 }, z[32] = { 0 }, e[4] = { 0x5a, 0x5a, 0x5a, 0x5a };
        CHECK(rgr(r, sizeof r) && memcmp(r, z, sizeof r));
        CHECK(rgr(e, 0) && e[0] == 0x5a && e[3] == 0x5a);
        CHECK(rgr(e + 1, 1));   /* 1 byte, unaligned */
    }
    if (cb) FreeLibrary(cb);
}
static void test_ncrypt(void)
{
    NCRYPT_PROV_HANDLE prov = 0, bad = 0;
    CHECK(NCryptOpenStorageProvider(&prov, NULL, 0) == 0 && prov);
    NCRYPT_PROV_HANDLE pcp = 0;
    CHECK(NCryptOpenStorageProvider(&pcp, MS_PLATFORM_CRYPTO_PROVIDER, 0) == 0 && pcp);   /* lightweight Proton-matching stub */
    CHECK(NCryptFreeObject(pcp) == 0);
    CHECK(NCryptOpenStorageProvider(&bad, L"Nonexistent Crypto Provider", 0) != 0 && !bad);
    CHECK(NCryptOpenStorageProvider(&bad, MS_KEY_STORAGE_PROVIDER, 1) == NTE_BAD_FLAGS);
    CHECK(NCryptIsAlgSupported(prov, BCRYPT_RSA_ALGORITHM, 0) == 0 && NCryptIsAlgSupported(prov, BCRYPT_ECDSA_P256_ALGORITHM, 0) == 0);
    CHECK(NCryptIsAlgSupported(prov, BCRYPT_SHA256_ALGORITHM, 0) == NTE_NOT_SUPPORTED);
    CHECK(NCryptIsAlgSupported(prov, BCRYPT_RSA_ALGORITHM, 20) == NTE_BAD_FLAGS);
    CHECK(NCryptIsAlgSupported(0, BCRYPT_RSA_ALGORITHM, 0) == NTE_INVALID_HANDLE);
    WCHAR wb[64]; DWORD r = 0;
    CHECK(NCryptGetProperty(prov, NCRYPT_NAME_PROPERTY, (BYTE *)wb, sizeof wb, &r, 0) == 0 && !wcscmp(wb, MS_KEY_STORAGE_PROVIDER));
    /* a named RSA key: create, finalize, use, reopen, delete */
    NCRYPT_KEY_HANDLE key = 0, key2 = 0;
    NCRYPT_KEY_HANDLE old = 0;
    if (NCryptOpenKey(prov, &old, L"titania-nc-test", 0, 0) == 0) NCryptDeleteKey(old, 0);
    CHECK(NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, L"titania-nc-test", 0, 0) == 0 && key);
    CHECK(NCryptCreatePersistedKey(0, &key2, BCRYPT_RSA_ALGORITHM, NULL, 0, 0) == NTE_INVALID_HANDLE);
    CHECK(NCryptCreatePersistedKey(prov, &key2, NULL, NULL, 0, 0) == HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER));
    DWORD len = 2048, pol = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    CHECK(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&len, 4, 0) == 0);
    CHECK(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&pol, 4, 0) == 0);
    CHECK(NCryptSetProperty(key, L"My Custom Property", (BYTE *)L"v", 4, 0) == NTE_NOT_SUPPORTED);
    CHECK(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&len, 2, 0) == NTE_INVALID_PARAMETER);
    CHECK(NCryptFinalizeKey(key, 0) == 0);
    CHECK(NCryptFinalizeKey(key, 0) == NTE_INVALID_HANDLE);   /* twice */
    CHECK(NCryptFinalizeKey(0, 0) == NTE_INVALID_HANDLE);
    DWORD v = 0;
    CHECK(NCryptGetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, &r, 0) == 0 && v == 2048 && r == 4);
    CHECK(NCryptGetProperty(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, (BYTE *)wb, sizeof wb, &r, 0) == 0 && !wcscmp(wb, L"RSA"));
    CHECK(NCryptGetProperty(key, NCRYPT_NAME_PROPERTY, (BYTE *)wb, 4, &r, 0) == NTE_BUFFER_TOO_SMALL && r == sizeof L"titania-nc-test");
    CHECK(NCryptGetProperty(key, NCRYPT_NAME_PROPERTY, NULL, 0, &r, 0) == 0 && r == sizeof L"titania-nc-test");
    CHECK(NCryptGetProperty(0, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, &r, 0) == NTE_INVALID_HANDLE);
    BYTE hash[32] = { 1, 2, 3 }, sig[512]; DWORD sl = 0;
    BCRYPT_PKCS1_PADDING_INFO pad = { BCRYPT_SHA256_ALGORITHM };
    CHECK(NCryptSignHash(key, &pad, hash, 32, NULL, 0, &sl, BCRYPT_PAD_PKCS1) == 0 && sl == 256);
    CHECK(NCryptSignHash(key, &pad, hash, 32, sig, sizeof sig, &sl, BCRYPT_PAD_PKCS1) == 0 && sl == 256);
    CHECK(NCryptVerifySignature(key, &pad, hash, 32, sig, sl, BCRYPT_PAD_PKCS1) == 0);
    sig[0] ^= 1;
    CHECK(NCryptVerifySignature(key, &pad, hash, 32, sig, sl, BCRYPT_PAD_PKCS1) == NTE_BAD_SIGNATURE);
    BYTE blob[2048]; DWORD bl = 0;
    CHECK(NCryptExportKey(key, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, NULL, 0, &bl, 0) == 0 && bl > 256);
    CHECK(NCryptExportKey(key, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, blob, sizeof blob, &bl, 0) == 0 && ((BCRYPT_RSAKEY_BLOB *)blob)->BitLength == 2048);
    CHECK(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, blob, sizeof blob, &bl, 0) == 0 && blob[0] == 0x30);
    CHECK(NCryptExportKey(key, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, blob, 8, &bl, 0) == NTE_BUFFER_TOO_SMALL);
    NCryptFreeObject(key);
    CHECK(NCryptCreatePersistedKey(prov, &key2, BCRYPT_RSA_ALGORITHM, L"titania-nc-test", 0, 0) == NTE_EXISTS);
    CHECK(NCryptOpenKey(prov, &key, L"titania-nc-test", 0, 0) == 0 && key);
    CHECK(NCryptGetProperty(key, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, &r, 0) == 0 && v == 2048);
    sig[0] ^= 1;
    CHECK(NCryptVerifySignature(key, &pad, hash, 32, sig, sl, BCRYPT_PAD_PKCS1) == 0);   /* the same key came back */
    /* enumeration finds it */
    NCryptKeyName *kn = NULL; void *state = NULL; int found = 0;
    while (NCryptEnumKeys(prov, NULL, &kn, &state, 0) == 0) { if (!wcscmp(kn->pszName, L"titania-nc-test")) found = 1; NCryptFreeBuffer(kn); }
    CHECK(found);
    NCryptFreeBuffer(state);
    CHECK(NCryptDeleteKey(key, 0) == 0);
    CHECK(NCryptOpenKey(prov, &key, L"titania-nc-test", 0, 0) == NTE_BAD_KEYSET);
    /* an ephemeral ECDSA key; no plaintext export without the policy */
    CHECK(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0) == 0 && NCryptFinalizeKey(key, 0) == 0);
    CHECK(NCryptSignHash(key, NULL, hash, 32, sig, sizeof sig, &sl, 0) == 0 && sl == 64);
    CHECK(NCryptVerifySignature(key, NULL, hash, 32, sig, sl, 0) == 0);
    CHECK(NCryptExportKey(key, 0, BCRYPT_ECCPRIVATE_BLOB, NULL, blob, sizeof blob, &bl, 0) == NTE_NOT_SUPPORTED);
    CHECK(NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, blob, sizeof blob, &bl, 0) == 0 && bl == 8 + 64);
    /* import the public blob back */
    NCRYPT_KEY_HANDLE pubk = 0;
    CHECK(NCryptImportKey(prov, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, &pubk, blob, bl, 0) == 0 && pubk);
    CHECK(NCryptVerifySignature(pubk, NULL, hash, 32, sig, sl, 0) == 0);
    CHECK(NCryptImportKey(prov, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, &pubk, blob, bl, 49) == NTE_BAD_FLAGS);
    CHECK(NCryptImportKey(prov, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, &pubk, NULL, 0, 0) == NTE_INVALID_PARAMETER);
    *(DWORD *)blob = 0x12345678;
    CHECK(NCryptImportKey(prov, 0, BCRYPT_PUBLIC_KEY_BLOB, NULL, &key2, blob, bl, 0) == NTE_INVALID_PARAMETER);
    NCryptFreeObject(pubk); NCryptFreeObject(key);
    /* NCRYPT_DO_NOT_FINALIZE: the export policy set after the import holds (bug: the flag was ignored) */
    DWORD ep = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    CHECK(NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0) == 0 &&
          NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&ep, 4, 0) == 0 && NCryptFinalizeKey(key, 0) == 0);
    BYTE p8[512]; DWORD p8l = 0;
    CHECK(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, p8, sizeof p8, &p8l, 0) == 0 && p8l > 32);
    NCryptFreeObject(key);
    NCryptBuffer nb = { (ULONG)(wcslen(L"titania-nc-dnf") + 1) * 2, NCRYPTBUFFER_PKCS_KEY_NAME, (void *)L"titania-nc-dnf" };
    NCryptBufferDesc nd = { NCRYPTBUFFER_VERSION, 1, &nb };
    CHECK(NCryptImportKey(prov, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &nd, &key, p8, p8l, NCRYPT_DO_NOT_FINALIZE_FLAG | NCRYPT_OVERWRITE_KEY_FLAG) == 0);
    CHECK(NCryptOpenKey(prov, &key2, L"titania-nc-dnf", 0, 0) == NTE_BAD_KEYSET);   /* not persisted before NCryptFinalizeKey */
    CHECK(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&ep, 4, 0) == 0 && NCryptFinalizeKey(key, 0) == 0);
    CHECK(NCryptFinalizeKey(key, 0) == NTE_INVALID_HANDLE);
    NCryptFreeObject(key);
    CHECK(NCryptOpenKey(prov, &key, L"titania-nc-dnf", 0, 0) == 0);
    DWORD p8l2 = 0;
    CHECK(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, blob, sizeof blob, &p8l2, 0) == 0 && p8l2 > 32);
    CHECK(NCryptDeleteKey(key, 0) == 0);
    /* handles */
    CHECK(NCryptFreeObject(0) == NTE_INVALID_HANDLE);
    void *junk = calloc(1, 64);
    CHECK(NCryptFreeObject((NCRYPT_HANDLE)junk) == NTE_INVALID_HANDLE && !NCryptIsKeyHandle((NCRYPT_KEY_HANDLE)junk));
    free(junk);
    NCryptAlgorithmName *algs = NULL; DWORD na = 0;
    CHECK(NCryptEnumAlgorithms(prov, NCRYPT_SIGNATURE_OPERATION, &na, &algs, 0) == 0 && na >= 4);
    NCryptFreeBuffer(algs);
    CHECK(NCryptFreeObject(prov) == 0);
}
static void test_cert_keys(void)
{
    /* a self-signed certificate on a new key container */
    BYTE nb[128]; DWORD nl = sizeof nb;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Titania Self Signed", CERT_X500_NAME_STR, NULL, nb, &nl, NULL));
    CERT_NAME_BLOB subject = { nl, nb };
    PCCERT_CONTEXT ss = CertCreateSelfSignCertificate(0, &subject, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(ss != NULL);
    if (!ss) return;
    CHECK(CertCompareCertificateName(X509_ASN_ENCODING, &ss->pCertInfo->Subject, &ss->pCertInfo->Issuer) && ss->pCertInfo->dwVersion == CERT_V3);
    CHECK(CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void *)ss, CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void *)ss, 0, NULL));
    CHECKERR(CertCreateSelfSignCertificate(0, NULL, 0, NULL, NULL, NULL, NULL, NULL), E_INVALIDARG);
    /* bug: a dNSName with a NUL ("good.test\0.evil.test") matched good.test, the string up to the NUL */
    {
        static const BYTE san[] = { 0x30, 0x1e, 0x82, 0x14, 'g','o','o','d','.','t','e','s','t',0,'.','e','v','i','l','.','t','e','s','t',
                                    0x82, 0x06, 'o','k','.','t','s','t' };
        CERT_EXTENSION ext = { (LPSTR)szOID_SUBJECT_ALT_NAME2, FALSE, { sizeof san, (BYTE *)san } };
        CERT_EXTENSIONS exts = { 1, &ext };
        PCCERT_CONTEXT nul = CertCreateSelfSignCertificate(0, &subject, 0, NULL, NULL, NULL, NULL, &exts);
        CERT_CHAIN_PARA cp = { sizeof cp };
        PCCERT_CHAIN_CONTEXT ch = NULL;
        CHECK(nul && CertGetCertificateChain(NULL, nul, NULL, NULL, &cp, 0, NULL, &ch) && ch);
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl = { { sizeof ssl }, AUTHTYPE_SERVER, 0x100 /* SECURITY_FLAG_IGNORE_UNKNOWN_CA */, (WCHAR *)L"ok.tst" };
        DWORD pe = policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, NULL);
        CHECK(pe == (DWORD)CERT_E_CN_NO_MATCH);   /* Win11 rejects entire SAN containing an embedded NUL */
        ssl.pwszServerName = (WCHAR *)L"good.test";
        CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, NULL) == (DWORD)CERT_E_CN_NO_MATCH);
        if (ch) CertFreeCertificateChain(ch);
        if (nul) CertFreeCertificateContext(nul);
    }
    /* its private key, as a CSP and as an NCrypt handle */
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE h = 0; DWORD spec = 0; BOOL fr = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(ss, CRYPT_ACQUIRE_COMPARE_KEY_FLAG, NULL, &h, &spec, &fr) && h && spec == AT_SIGNATURE && fr);
    CERT_PUBLIC_KEY_INFO *spki = NULL; DWORD sl = 0;
    CHECK(CryptExportPublicKeyInfo(h, AT_SIGNATURE, X509_ASN_ENCODING, NULL, &sl) && sl > sizeof(CERT_PUBLIC_KEY_INFO));
    spki = malloc(sl);
    CHECK(CryptExportPublicKeyInfo(h, AT_SIGNATURE, X509_ASN_ENCODING, spki, &sl) && CertComparePublicKeyInfo(X509_ASN_ENCODING, spki, &ss->pCertInfo->SubjectPublicKeyInfo));
    DWORD small = 8;
    CHECKERR(CryptExportPublicKeyInfo(h, AT_SIGNATURE, X509_ASN_ENCODING, spki, &small), ERROR_MORE_DATA);
    CHECKERR(CryptExportPublicKeyInfo(h, AT_KEYEXCHANGE, X509_ASN_ENCODING, spki, &sl), NTE_NO_KEY);
    free(spki);
    /* sign another certificate with it */
    CERT_INFO *ci = NULL; DWORD cl = 0;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, fx_leaf_der, sizeof fx_leaf_der, CRYPT_DECODE_ALLOC_FLAG, NULL, &ci, &cl));
    CRYPT_ALGORITHM_IDENTIFIER sa = { (LPSTR)szOID_RSA_SHA256RSA, { 0, NULL } };
    BYTE *enc = NULL; DWORD encl = 0;
    CHECK(ci && CryptSignAndEncodeCertificate(h, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, ci, &sa, NULL, NULL, &encl) && encl);
    enc = malloc(encl);
    CHECK(CryptSignAndEncodeCertificate(h, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, ci, &sa, NULL, enc, &encl));
    CHECK(CryptVerifyCertificateSignature(0, X509_ASN_ENCODING, enc, encl, &ss->pCertInfo->SubjectPublicKeyInfo));
    CHECKERR(CryptSignAndEncodeCertificate(h, AT_SIGNATURE, X509_ASN_ENCODING, X509_NAME, ci, &sa, NULL, enc, &encl), ERROR_FILE_NOT_FOUND);
    free(enc); LocalFree(ci);
    if (fr) CryptReleaseContext(h, 0);
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE nk = 0;
    CHECK(CryptAcquireCertificatePrivateKey(ss, CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, NULL, &nk, &spec, &fr) && nk && spec == CERT_NCRYPT_KEY_SPEC && fr && NCryptIsKeyHandle(nk));
    if (nk) NCryptFreeObject(nk);
    /* cached: the certificate keeps the handle */
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE c1 = 0, c2 = 0;
    CHECK(CryptAcquireCertificatePrivateKey(ss, CRYPT_ACQUIRE_CACHE_FLAG, NULL, &c1, &spec, &fr) && !fr);
    CHECK(CryptAcquireCertificatePrivateKey(ss, CRYPT_ACQUIRE_CACHE_FLAG, NULL, &c2, &spec, &fr) && c2 == c1 && !fr);
    /* no key */
    PCCERT_CONTEXT leaf = mk(fx_leaf_der, sizeof fx_leaf_der);
    CHECKERR(CryptAcquireCertificatePrivateKey(leaf, 0, NULL, &h, &spec, &fr), CRYPT_E_NO_KEY_PROPERTY);
    CHECKERR(CryptAcquireCertificatePrivateKey(NULL, 0, NULL, &h, &spec, &fr), E_INVALIDARG);
    /* the wrong certificate for the key */
    CRYPT_KEY_PROV_INFO *kpi = NULL; DWORD kl = 0;
    CertGetCertificateContextProperty(ss, CERT_KEY_PROV_INFO_PROP_ID, NULL, &kl);
    kpi = malloc(kl);
    CHECK(CertGetCertificateContextProperty(ss, CERT_KEY_PROV_INFO_PROP_ID, kpi, &kl));
    CertSetCertificateContextProperty(leaf, CERT_KEY_PROV_INFO_PROP_ID, 0, kpi);
    CHECKERR(CryptAcquireCertificatePrivateKey(leaf, CRYPT_ACQUIRE_COMPARE_KEY_FLAG, NULL, &h, &spec, &fr), NTE_BAD_PUBLIC_KEY);
    HCRYPTPROV del = 0;
    CryptAcquireContextW(&del, kpi->pwszContainerName, kpi->pwszProvName, kpi->dwProvType, CRYPT_DELETEKEYSET);
    free(kpi);
    CertFreeCertificateContext(leaf);
    CertFreeCertificateContext(ss);
}
static void test_pfx(void)
{
    CRYPT_DATA_BLOB pfx = { sizeof fx_leaf_pfx, (BYTE *)fx_leaf_pfx }, junk = { 5, (BYTE *)"junk!" };
    CHECK(PFXIsPFXBlob(&pfx) && !PFXIsPFXBlob(&junk));
    CHECK(PFXVerifyPassword(&pfx, L"titania", 0) && !PFXVerifyPassword(&pfx, L"wrong", 0) && !PFXVerifyPassword(&junk, L"titania", 0));
    CHECKERR(PFXImportCertStore(&pfx, L"wrong", 0), ERROR_INVALID_PASSWORD);
    CHECKERR(PFXImportCertStore(&junk, L"titania", 0), CRYPT_E_BAD_ENCODE);
    HCERTSTORE s = PFXImportCertStore(&pfx, L"titania", CRYPT_EXPORTABLE);
    CHECK(s && count_certs(s) == 2);
    if (!s) return;
    PCCERT_CONTEXT leaf = CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, L"leaf.example.test", NULL);
    WCHAR fn[64]; DWORD fl = sizeof fn;
    CHECK(leaf && CertGetCertificateContextProperty(leaf, CERT_FRIENDLY_NAME_PROP_ID, fn, &fl) && !wcscmp(fn, L"Titania Leaf"));
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE h = 0; DWORD spec = 0; BOOL fr = FALSE;
    CHECK(leaf && CryptAcquireCertificatePrivateKey(leaf, CRYPT_ACQUIRE_COMPARE_KEY_FLAG, NULL, &h, &spec, &fr) && spec == AT_KEYEXCHANGE);
    /* the imported key signs exactly what OpenSSL signed */
    HCRYPTHASH hh = 0; BYTE sig[512]; DWORD sl = sizeof sig;
    HCRYPTPROV ha = h ? aes_twin(h) : 0;
    CHECK(ha && CryptCreateHash(ha, CALG_SHA_256, 0, 0, &hh) && CryptHashData(hh, (const BYTE *)"abc", 3, 0) && CryptSignHashW(hh, AT_KEYEXCHANGE, NULL, 0, sig, &sl));
    rev(sig, sl);
    CHECK(sl == sizeof fx_leaf_sig && !memcmp(sig, fx_leaf_sig, sl));
    if (hh) CryptDestroyHash(hh);
    if (ha) CryptReleaseContext(ha, 0);
    if (fr) CryptReleaseContext(h, 0);
    /* export again with a new password, import that */
    CRYPT_DATA_BLOB out = { 0, NULL };
    CHECK(PFXExportCertStoreEx(s, &out, L"again", NULL, EXPORT_PRIVATE_KEYS) && out.cbData);
    out.pbData = malloc(out.cbData);
    CHECK(PFXExportCertStoreEx(s, &out, L"again", NULL, EXPORT_PRIVATE_KEYS));
    HCERTSTORE s2 = PFXImportCertStore(&out, L"again", 0);
    PCCERT_CONTEXT l2 = s2 ? CertFindCertificateInStore(s2, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, NULL, NULL) : NULL;
    CHECK(s2 && count_certs(s2) == 2 && l2 && l2->cbCertEncoded == sizeof fx_leaf_der);
    /* a non-exportable key cannot be exported again */
    CRYPT_DATA_BLOB out2 = { 0, NULL };
    CHECKERR(PFXExportCertStoreEx(s2, &out2, L"x", NULL, EXPORT_PRIVATE_KEYS | REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY), NTE_BAD_KEY);
    CertFreeCertificateContext(l2);
    CertCloseStore(s2, 0);
    DWORD full = out.cbData; out.cbData = 10;
    CHECKERR(PFXExportCertStoreEx(s, &out, L"again", NULL, EXPORT_PRIVATE_KEYS), ERROR_SUCCESS);
    CHECK(out.cbData == full);
    free(out.pbData);
    CHECKERR(PFXExportCertStoreEx(NULL, &out, L"again", NULL, 0), ERROR_INVALID_PARAMETER);
    CertFreeCertificateContext(leaf);
    CertCloseStore(s, 0);
    /* into the CNG key storage provider; and not persisted at all */
    s = PFXImportCertStore(&pfx, L"titania", PKCS12_ALWAYS_CNG_KSP);
    leaf = s ? CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, NULL, NULL) : NULL;
    BYTE kb[512]; DWORD kl = sizeof kb;
    CHECK(leaf && CertGetCertificateContextProperty(leaf, CERT_KEY_PROV_INFO_PROP_ID, kb, &kl) && ((CRYPT_KEY_PROV_INFO *)kb)->dwProvType == 0);
    CHECKERR(CryptAcquireCertificatePrivateKey(leaf, 0, NULL, &h, &spec, &fr), NTE_BAD_PROV_TYPE);   /* a CNG key needs the NCrypt flags */
    CHECK(CryptAcquireCertificatePrivateKey(leaf, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG, NULL, &h, &spec, &fr) && spec == CERT_NCRYPT_KEY_SPEC);
    BYTE hash[32]; DWORD hl = 32;
    CryptHashCertificate2(L"SHA256", 0, NULL, (const BYTE *)"abc", 3, hash, &hl);
    BCRYPT_PKCS1_PADDING_INFO pad = { BCRYPT_SHA256_ALGORITHM };
    CHECK(NCryptSignHash(h, &pad, hash, 32, sig, sizeof sig, &sl, BCRYPT_PAD_PKCS1) == 0 && sl == sizeof fx_leaf_sig && !memcmp(sig, fx_leaf_sig, sl));
    if (fr) NCryptFreeObject(h);
    CertFreeCertificateContext(leaf);
    CertCloseStore(s, 0);
    /* an in-process key: NCrypt with PKCS12_ALWAYS_CNG_KSP (an RSA key without it is a CryptoAPI one, wave_1061) */
    s = PFXImportCertStore(&pfx, L"titania", PKCS12_NO_PERSIST_KEY | PKCS12_ALWAYS_CNG_KSP);
    leaf = s ? CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, NULL, NULL) : NULL;
    CHECK(leaf && CryptAcquireCertificatePrivateKey(leaf, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG, NULL, &h, &spec, &fr) && spec == CERT_NCRYPT_KEY_SPEC && !fr);
    out2.cbData = 0; out2.pbData = NULL;
    CHECKERR(PFXExportCertStoreEx(s, &out2, L"x", NULL, EXPORT_PRIVATE_KEYS | REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY), NTE_BAD_KEY);
    CertFreeCertificateContext(leaf);
    CertCloseStore(s, 0);
    /* bug: PKCS12_NO_PERSIST_KEY dropped CRYPT_EXPORTABLE */
    s = PFXImportCertStore(&pfx, L"titania", PKCS12_NO_PERSIST_KEY | PKCS12_ALWAYS_CNG_KSP | CRYPT_EXPORTABLE);
    leaf = s ? CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, NULL, NULL) : NULL;
    DWORD pol = 0, pr = 0;
    CHECK(leaf && CryptAcquireCertificatePrivateKey(leaf, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG, NULL, &h, &spec, &fr) &&
          NCryptGetProperty(h, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&pol, 4, &pr, 0) == 0 && pol == (NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG));
    /* bug: PFX export asked for plaintext export; NCRYPT_ALLOW_EXPORT_FLAG is enough (the PFX encrypts the key) */
    pol = NCRYPT_ALLOW_EXPORT_FLAG;
    CHECK(h && NCryptSetProperty(h, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&pol, 4, 0) == 0);
    CHECK(PFXExportCertStoreEx(s, &out2, L"x", NULL, EXPORT_PRIVATE_KEYS | REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY) && out2.cbData);
    CertFreeCertificateContext(leaf);
    CertCloseStore(s, 0);
}

static void test_protect_memory(void)
{
    BYTE a[32], b[32];
    memcpy(a, "0123456789abcdef0123456789abcdef", 32); memcpy(b, a, 32);
    CHECK(CryptProtectMemory(a, 32, CRYPTPROTECTMEMORY_SAME_PROCESS) && memcmp(a, b, 32));   /* bug: it did nothing */
    BYTE c[32]; memcpy(c, b, 32);
    CHECK(CryptProtectMemory(c, 32, CRYPTPROTECTMEMORY_SAME_PROCESS) && !memcmp(a, c, 32));  /* deterministic within the process */
    CHECK(CryptUnprotectMemory(a, 32, CRYPTPROTECTMEMORY_SAME_PROCESS) && !memcmp(a, b, 32));
    CHECK(CryptProtectMemory(c, 32, CRYPTPROTECTMEMORY_CROSS_PROCESS) && CryptUnprotectMemory(c, 32, CRYPTPROTECTMEMORY_SAME_LOGON) && memcmp(c, a, 32));   /* another key */
    CHECKERR(CryptProtectMemory(a, 15, 0), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptProtectMemory(a, 16, 7), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptProtectMemory(NULL, 0, 0), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptUnprotectMemory(NULL, 16, 0), ERROR_NOACCESS);
}

/* the CMS signer info of signer 0 of an encoded message (malloc'd), NULL on failure */
static CMSG_CMS_SIGNER_INFO *cms_signer(const BYTE *msg, DWORD ml)
{
    HCRYPTMSG h = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
    DWORD l = 0; CMSG_CMS_SIGNER_INFO *si = NULL;
    if (h && CryptMsgUpdate(h, msg, ml, TRUE) && CryptMsgGetParam(h, CMSG_CMS_SIGNER_INFO_PARAM, 0, NULL, &l) && (si = malloc(l)) &&
        !CryptMsgGetParam(h, CMSG_CMS_SIGNER_INFO_PARAM, 0, si, &l)) { free(si); si = NULL; }
    if (h) CryptMsgClose(h);
    return si;
}
static BOOL has_attr(const CRYPT_ATTRIBUTES *a, const char *oid)
{
    for (DWORD i = 0; i < a->cAttr; i++) if (!strcmp(a->rgAttr[i].pszObjId, oid)) return TRUE;
    return FALSE;
}

/* CERT_CHAIN_POLICY_IGNORE_INVALID_BASIC_CONSTRAINTS_FLAG on a certificate issued by the (non-CA) leaf */
static void test_basic_constraints_flag(PCCERT_CONTEXT leaf)
{
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh = 0; DWORD spec = 0; BOOL fr = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(leaf, 0, NULL, &kh, &spec, &fr));
    BYTE nb[64]; DWORD nl = sizeof nb;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=sub.example.test", CERT_X500_NAME_STR, NULL, nb, &nl, NULL));
    BYTE sn[] = { 0x42 };
    CERT_INFO ci = *leaf->pCertInfo;
    ci.SerialNumber.cbData = 1; ci.SerialNumber.pbData = sn;
    ci.Issuer = leaf->pCertInfo->Subject; ci.Subject.cbData = nl; ci.Subject.pbData = nb;
    ci.cExtension = 0; ci.rgExtension = NULL;
    CRYPT_ALGORITHM_IDENTIFIER alg = { (LPSTR)szOID_RSA_SHA256RSA };
    BYTE der[2048]; DWORD dl = sizeof der;
    CHECK(CryptSignAndEncodeCertificate(kh, spec, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, der, &dl));
    if (fr) CryptReleaseContext(kh, 0);
    HCERTCHAINENGINE eng = pki_engine();
    HCERTSTORE extra = pki_store();
    CertAddCertificateContextToStore(extra, leaf, CERT_STORE_ADD_REPLACE_EXISTING, NULL);
    PCCERT_CHAIN_CONTEXT ch = chain_of(eng, der, dl, extra, 0, NULL);
    CHECK(ch && (ch->TrustStatus.dwErrorStatus & CERT_TRUST_INVALID_BASIC_CONSTRAINTS));
    const DWORD U = CERT_CHAIN_POLICY_IGNORE_WRONG_USAGE_FLAG;   /* the leaf's EKU does not cover the new certificate */
    CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, U, NULL, NULL) == (DWORD)TRUST_E_BASIC_CONSTRAINTS);
    /* bug: the flag was taken as 0x80 (CERT_CHAIN_POLICY_IGNORE_INVALID_POLICY_FLAG) */
    CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, U | CERT_CHAIN_POLICY_IGNORE_INVALID_BASIC_CONSTRAINTS_FLAG, NULL, NULL) == 0);
    CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, U | CERT_CHAIN_POLICY_IGNORE_INVALID_POLICY_FLAG, NULL, NULL) == (DWORD)TRUST_E_BASIC_CONSTRAINTS);
    if (ch) CertFreeCertificateChain(ch);
    CertCloseStore(extra, 0);
    CertFreeCertificateChainEngine(eng);
}

static void test_messages_more(PCCERT_CONTEXT leaf, PCCERT_CONTEXT inter)
{
    test_basic_constraints_flag(leaf);
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    CRYPT_VERIFY_MESSAGE_PARA vp = { sizeof vp, ENC };
    CRYPT_SIGN_MESSAGE_PARA sp; memset(&sp, 0, sizeof sp);
    sp.cbSize = sizeof sp; sp.dwMsgEncodingType = ENC; sp.pSigningCert = leaf;
    sp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256; sp.cMsgCert = 1; sp.rgpMsgCert = &leaf;
    static BYTE msg[8192], msg2[8192]; DWORD ml, ml2;
    const BYTE *one[1] = { (const BYTE *)"hello" }; DWORD one_l[1] = { 5 };
    const BYTE *two[2] = { (const BYTE *)"hel", (const BYTE *)"lo" }; DWORD two_l[2] = { 3, 2 };
    PCCERT_CONTEXT signer;

    /* CryptSignMessage: no authenticated attributes unless given; with them contentType and messageDigest join */
    ml = sizeof msg;
    CHECK(CryptSignMessage(&sp, FALSE, 1, one, one_l, msg, &ml));
    CMSG_CMS_SIGNER_INFO *si = cms_signer(msg, ml);
    CHECK(si && si->AuthAttrs.cAttr == 0 && si->UnauthAttrs.cAttr == 0);
    free(si);
    BYTE av[] = { 0x04, 0x02, 'h', 'i' };
    CRYPT_ATTR_BLOB ab = { sizeof av, av };
    CRYPT_ATTRIBUTE at = { (LPSTR)"1.2.3.4", 1, &ab };
    sp.cAuthAttr = 1; sp.rgAuthAttr = &at; sp.cUnauthAttr = 1; sp.rgUnauthAttr = &at;
    ml = sizeof msg;
    CHECK(CryptSignMessage(&sp, FALSE, 1, one, one_l, msg, &ml));
    si = cms_signer(msg, ml);
    CHECK(si && si->AuthAttrs.cAttr == 3 && has_attr(&si->AuthAttrs, "1.2.3.4") && has_attr(&si->AuthAttrs, szOID_RSA_contentType) &&
          has_attr(&si->AuthAttrs, szOID_RSA_messageDigest) && si->UnauthAttrs.cAttr == 1 && has_attr(&si->UnauthAttrs, "1.2.3.4"));
    free(si);
    BYTE out[64]; DWORD ol = sizeof out;
    CHECK(CryptVerifyMessageSignature(&vp, 0, msg, ml, out, &ol, NULL) && ol == 5 && !memcmp(out, "hello", 5));
    memcpy(msg2, msg, ml);
    for (DWORD i = 0; i + 5 <= ml; i++) if (!memcmp(msg2 + i, "hello", 5)) { msg2[i] = 'j'; break; }
    ol = sizeof out;
    CHECKERR(CryptVerifyMessageSignature(&vp, 0, msg2, ml, out, &ol, NULL), CRYPT_E_HASH_VALUE);   /* messageDigest no longer matches */
    at.pszObjId = NULL;
    ml2 = sizeof msg2;
    CHECKERR(CryptSignMessage(&sp, FALSE, 1, one, one_l, msg2, &ml2), E_INVALIDARG);
    at.pszObjId = (LPSTR)"1.2.3.4"; av[1] = 0x09;   /* a value that is not DER */
    ml2 = sizeof msg2;
    CHECKERR(CryptSignMessage(&sp, FALSE, 1, one, one_l, msg2, &ml2), E_INVALIDARG);
    av[1] = 0x02;
    sp.cAuthAttr = sp.cUnauthAttr = 0; sp.rgAuthAttr = sp.rgUnauthAttr = NULL;
    /* CRLs go into the message */
    PCCRL_CONTEXT crl = CertCreateCRLContext(X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl);
    sp.cMsgCrl = 1; sp.rgpMsgCrl = &crl;
    ml2 = sizeof msg2;
    CHECK(crl && CryptSignMessage(&sp, FALSE, 1, one, one_l, msg2, &ml2));
    HCRYPTMSG h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    DWORD v = 0, vl = sizeof v;
    CHECK(CryptMsgUpdate(h, msg2, ml2, TRUE) && CryptMsgGetParam(h, CMSG_CRL_COUNT_PARAM, 0, &v, &vl) && v == 1);
    CryptMsgClose(h);
    sp.rgpMsgCrl = NULL;
    CHECKERR(CryptSignMessage(&sp, FALSE, 1, one, one_l, msg2, &ml2), E_INVALIDARG);   /* cMsgCrl without the array */
    sp.cMsgCrl = 0;
    CertFreeCRLContext(crl);
    CHECKERR(CryptSignMessage(&sp, FALSE, 1, NULL, NULL, msg2, &ml2), E_INVALIDARG);
    CHECKERR(CryptSignMessage(&sp, FALSE, 2, two, two_l, msg2, &ml2), E_INVALIDARG);   /* several pieces only detached */

    /* CryptSignMessage detached + CryptVerifyDetachedMessageSignature: the pieces are concatenated */
    ml = sizeof msg;
    CHECK(CryptSignMessage(&sp, TRUE, 2, two, two_l, msg, &ml));
    signer = NULL;
    CHECK(CryptVerifyDetachedMessageSignature(&vp, 0, msg, ml, 1, one, one_l, &signer) && signer && CertCompareCertificate(X509_ASN_ENCODING, signer->pCertInfo, leaf->pCertInfo));
    CertFreeCertificateContext(signer);
    CHECK(CryptVerifyDetachedMessageSignature(&vp, 0, msg, ml, 2, two, two_l, NULL));
    signer = (PCCERT_CONTEXT)1;
    CHECKERR(CryptVerifyDetachedMessageSignature(&vp, 0, msg, ml, 1, two, two_l, &signer), NTE_BAD_SIGNATURE);   /* only "hel" */
    CHECK(signer == NULL);
    CHECKERR(CryptVerifyDetachedMessageSignature(&vp, 1, msg, ml, 1, one, one_l, NULL), CRYPT_E_NO_SIGNER);
    CHECKERR(CryptVerifyDetachedMessageSignature(&vp, 0, msg, ml, 1, NULL, NULL, NULL), E_INVALIDARG);
    CHECKERR(CryptVerifyDetachedMessageSignature(&vp, 0, (const BYTE *)"\x04\x01x", 3, 1, one, one_l, NULL), CRYPT_E_ASN1_BADTAG);
    CHECKERR(CryptVerifyDetachedMessageSignature(&vp, 0, NULL, 0, 1, one, one_l, NULL), CRYPT_E_ASN1_EOD);
    vp.cbSize = 4;
    CHECKERR(CryptVerifyDetachedMessageSignature(&vp, 0, msg, ml, 1, one, one_l, NULL), E_INVALIDARG);
    vp.cbSize = sizeof vp;
    /* decoding a detached signature: the content follows the message's final update */
    h = CryptMsgOpenToDecode(ENC, CMSG_DETACHED_FLAG, 0, 0, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE));
    CHECK(CryptMsgUpdate(h, two[0], two_l[0], FALSE) && CryptMsgUpdate(h, two[1], two_l[1], TRUE));   /* the content in pieces */
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo));
    CHECKERR(CryptMsgUpdate(h, two[1], two_l[1], TRUE), CRYPT_E_MSG_ERROR);
    CryptMsgClose(h);
    /* Windows: verifying before the content came finishes the hash over nothing; the content can no longer come */
    h = CryptMsgOpenToDecode(ENC, CMSG_DETACHED_FLAG, 0, 0, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE));
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo), NTE_BAD_SIGNATURE);
    CHECKERR(CryptMsgUpdate(h, one[0], 5, TRUE), CRYPT_E_MSG_ERROR);
    CryptMsgClose(h);
    h = CryptMsgOpenToDecode(ENC, CMSG_DETACHED_FLAG, 0, 0, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE) && CryptMsgUpdate(h, one[0], 4, TRUE));
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo), NTE_BAD_SIGNATURE);   /* "hell" */
    CryptMsgClose(h);
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);   /* without the flag no content can come */
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE));
    CHECKERR(CryptMsgUpdate(h, one[0], 5, TRUE), CRYPT_E_MSG_ERROR);
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo), NTE_BAD_SIGNATURE);   /* over no content */
    CryptMsgClose(h);
    CHECK(CryptMsgOpenToDecode(X509_ASN_ENCODING, 0, 0, 0, NULL, NULL) == NULL && GetLastError() == E_INVALIDARG);

    /* CryptGetMessageSignerCount */
    CHECK(CryptGetMessageSignerCount(ENC, msg, ml) == 1);
    SetLastError(0xdeadbeef);
    CHECK(CryptGetMessageSignerCount(ENC, (const BYTE *)"\x04\x01x", 3) == -1 && GetLastError() == CRYPT_E_ASN1_BADTAG);
    SetLastError(0xdeadbeef);
    CHECK(CryptGetMessageSignerCount(X509_ASN_ENCODING, msg, ml) == -1 && GetLastError() == E_INVALIDARG);
    SetLastError(0xdeadbeef);
    CHECK(CryptGetMessageSignerCount(ENC, NULL, 0) == -1 && GetLastError() == CRYPT_E_ASN1_EOD);

    /* CryptMsgDuplicate: a reference; the message lives until the last CryptMsgClose */
    ml = sizeof msg;
    CHECK(CryptSignMessage(&sp, FALSE, 1, one, one_l, msg, &ml));
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE));
    HCRYPTMSG dup = CryptMsgDuplicate(h);
    CHECK(dup == h);
    CHECK(CryptMsgClose(h));
    vl = sizeof v; CHECK(CryptMsgGetParam(dup, CMSG_SIGNER_COUNT_PARAM, 0, &v, &vl) && v == 1);
    CHECK(CryptMsgDuplicate(NULL) == NULL);

    /* CryptMsgGetAndVerifySigner */
    HCERTSTORE good = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL), other = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CertAddCertificateContextToStore(good, leaf, CERT_STORE_ADD_ALWAYS, NULL);
    CertAddCertificateContextToStore(other, inter, CERT_STORE_ADD_ALWAYS, NULL);
    DWORD idx = 7; signer = NULL;
    CHECK(CryptMsgGetAndVerifySigner(dup, 0, NULL, 0, &signer, &idx) && idx == 0 && signer && CertCompareCertificate(X509_ASN_ENCODING, signer->pCertInfo, leaf->pCertInfo));
    CertFreeCertificateContext(signer);
    signer = (PCCERT_CONTEXT)1;
    CHECKERR(CryptMsgGetAndVerifySigner(dup, 0, NULL, CMSG_TRUSTED_SIGNER_FLAG, &signer, NULL), CRYPT_E_NO_TRUSTED_SIGNER);   /* the message's own certificates don't count */
    CHECK(signer == NULL);
    CHECKERR(CryptMsgGetAndVerifySigner(dup, 1, &other, CMSG_TRUSTED_SIGNER_FLAG, NULL, NULL), CRYPT_E_NO_TRUSTED_SIGNER);
    CHECK(CryptMsgGetAndVerifySigner(dup, 1, &good, CMSG_TRUSTED_SIGNER_FLAG, NULL, NULL));
    idx = 0;
    CHECK(CryptMsgGetAndVerifySigner(dup, 2, (HCERTSTORE[]){ other, good }, CMSG_TRUSTED_SIGNER_FLAG | CMSG_USE_SIGNER_INDEX_FLAG, NULL, &idx) && idx == 0);
    idx = 1;
    CHECKERR(CryptMsgGetAndVerifySigner(dup, 0, NULL, CMSG_USE_SIGNER_INDEX_FLAG, NULL, &idx), CRYPT_E_INVALID_INDEX);
    CHECKERR(CryptMsgGetAndVerifySigner(dup, 0, NULL, CMSG_USE_SIGNER_INDEX_FLAG, NULL, NULL), E_INVALIDARG);
    CHECKERR(CryptMsgGetAndVerifySigner(dup, 1, NULL, 0, NULL, NULL), E_INVALIDARG);
    CHECKERR(CryptMsgGetAndVerifySigner(NULL, 0, NULL, 0, NULL, NULL), E_INVALIDARG);
    CryptMsgClose(dup);
    memcpy(msg2, msg, ml);
    msg2[ml - 1] ^= 1;   /* the signature is the message's last element */
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, msg2, ml, TRUE));
    CHECKERR(CryptMsgGetAndVerifySigner(h, 0, NULL, 0, NULL, NULL), NTE_BAD_SIGNATURE);
    CHECK(CryptMsgGetAndVerifySigner(h, 0, NULL, CMSG_SIGNER_ONLY_FLAG, NULL, NULL));   /* finds the signer without checking */
    CryptMsgClose(h);
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, NULL);
    CHECKERR(CryptMsgGetAndVerifySigner(h, 0, NULL, 0, NULL, NULL), CRYPT_E_NO_TRUSTED_SIGNER);   /* no signer (as Windows) */
    CryptMsgClose(h);

    /* CMSG_CTRL_VERIFY_SIGNATURE_EX with a public key and with a chain */
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE));
    CMSG_CTRL_VERIFY_SIGNATURE_EX_PARA ve = { sizeof ve, 0, 0, CMSG_VERIFY_SIGNER_PUBKEY, &leaf->pCertInfo->SubjectPublicKeyInfo };
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve));
    ve.pvSigner = &inter->pCertInfo->SubjectPublicKeyInfo;
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve), NTE_BAD_SIGNATURE);
    CERT_CHAIN_PARA cp = { sizeof cp };
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CHECK(CertGetCertificateChain(NULL, leaf, NULL, good, &cp, 0, NULL, &chain) && chain);
    ve.dwSignerType = CMSG_VERIFY_SIGNER_CHAIN; ve.pvSigner = (void *)chain;
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve));
    ve.dwSignerIndex = 1;
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve), CRYPT_E_SIGNER_NOT_FOUND);
    ve.dwSignerIndex = 0;
    CertFreeCertificateChain(chain);
    ve.dwSignerType = CMSG_VERIFY_SIGNER_NULL;
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve), E_INVALIDARG);
    ve.dwSignerType = CMSG_VERIFY_SIGNER_CERT; ve.pvSigner = NULL;
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve), E_INVALIDARG);
    CryptMsgClose(h);
    CertCloseStore(good, 0); CertCloseStore(other, 0);

    /* CryptMsgOpenToEncode (signed) */
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh = 0; DWORD spec = 0; BOOL fr = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(leaf, 0, NULL, &kh, &spec, &fr));
    CMSG_SIGNER_ENCODE_INFO se; memset(&se, 0, sizeof se);
    se.cbSize = sizeof se; se.pCertInfo = leaf->pCertInfo; se.hCryptProv = kh; se.dwKeySpec = spec; se.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    PCCERT_CONTEXT rev = mk(fx_rev_der, sizeof fx_rev_der);
    CHECK(rev && CertCompareCertificateName(X509_ASN_ENCODING, &rev->pCertInfo->Issuer, &leaf->pCertInfo->Issuer));
    CERT_BLOB certs[2] = { { rev->cbCertEncoded, rev->pbCertEncoded }, { leaf->cbCertEncoded, leaf->pbCertEncoded } };
    CRL_BLOB crlb = { sizeof fx_inter_crl, (BYTE *)fx_inter_crl };
    CMSG_SIGNED_ENCODE_INFO sei; memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei; sei.cSigners = 1; sei.rgSigners = &se; sei.cCertEncoded = 2; sei.rgCertEncoded = certs; sei.cCrlEncoded = 1; sei.rgCrlEncoded = &crlb;
    /* bug: the signer was the first certificate with the signer's issuer (here a different one, same CA) */
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"abc", 3, TRUE));
    /* Windows: an encoded message takes no controls and has no certificate parameters */
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo), E_INVALIDARG);
    vl = sizeof v; CHECKERR(CryptMsgGetParam(h, CMSG_CERT_COUNT_PARAM, 0, &v, &vl), CRYPT_E_INVALID_MSG_TYPE);
    ml = sizeof msg;
    CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    CryptMsgClose(h);
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE));
    vl = sizeof v; CHECK(CryptMsgGetParam(h, CMSG_CERT_COUNT_PARAM, 0, &v, &vl) && v == 2);
    vl = sizeof v; CHECK(CryptMsgGetParam(h, CMSG_CRL_COUNT_PARAM, 0, &v, &vl) && v == 1);
    CryptMsgClose(h);
    DWORD calc = CryptMsgCalculateEncodedLength(ENC, 0, CMSG_SIGNED, &sei, NULL, 3);
    CHECK(calc == ml);
    CHECK(CryptMsgCalculateEncodedLength(ENC, CMSG_BARE_CONTENT_FLAG, CMSG_SIGNED, &sei, NULL, 3) < ml);
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE) && CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo));
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, rev->pCertInfo), CRYPT_E_SIGNER_NOT_FOUND);
    CryptMsgClose(h);
    /* bug: a signer certificate missing from rgCertEncoded failed with CRYPT_E_SIGNER_NOT_FOUND; Windows only needs its CERT_INFO */
    sei.cCertEncoded = 0; sei.cCrlEncoded = 0;
    h = CryptMsgOpenToEncode(ENC, CMSG_DETACHED_FLAG, CMSG_SIGNED, &sei, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"hel", 3, FALSE) && CryptMsgUpdate(h, (const BYTE *)"lo", 2, TRUE));
    ml = sizeof msg;
    CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    CHECKERR(CryptMsgUpdate(h, (const BYTE *)"x", 1, TRUE), CRYPT_E_MSG_ERROR);
    CryptMsgClose(h);
    h = CryptMsgOpenToDecode(ENC, CMSG_DETACHED_FLAG, 0, 0, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE) && CryptMsgUpdate(h, one[0], 5, TRUE) && CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo));
    CryptMsgClose(h);
    /* authenticated attributes */
    at.pszObjId = (LPSTR)"1.2.3.4";
    se.cAuthAttr = 1; se.rgAuthAttr = &at;
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
    at.pszObjId = (LPSTR)"9.9";   /* the message keeps its own copy */
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"abc", 3, TRUE));
    ml = sizeof msg;
    CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    CryptMsgClose(h);
    si = cms_signer(msg, ml);
    CHECK(si && si->AuthAttrs.cAttr == 3 && has_attr(&si->AuthAttrs, "1.2.3.4"));
    free(si);
    se.cAuthAttr = 0; se.rgAuthAttr = NULL;
    /* errors */
    se.HashAlgorithm.pszObjId = (LPSTR)"1.2.3";
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL), CRYPT_E_UNKNOWN_ALGO);
    se.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256; se.hCryptProv = 0;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL), E_INVALIDARG);
    se.hCryptProv = kh;
    CERT_BLOB junk = { 3, (BYTE *)"\x04\x01x" };
    sei.cCertEncoded = 1; sei.rgCertEncoded = &junk;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL), CRYPT_E_ASN1_BADTAG);
    sei.cCertEncoded = 0;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, NULL, NULL, NULL), E_INVALIDARG);
    /* a certificates-only message (no signer) */
    sei.cSigners = 0; sei.cCertEncoded = 1; sei.rgCertEncoded = &certs[1];
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
    ml = sizeof msg;
    CHECK(h && CryptMsgUpdate(h, NULL, 0, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    CryptMsgClose(h);
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE));
    vl = sizeof v; CHECK(CryptMsgGetParam(h, CMSG_SIGNER_COUNT_PARAM, 0, &v, &vl) && v == 0);
    vl = sizeof v; CHECK(CryptMsgGetParam(h, CMSG_CERT_COUNT_PARAM, 0, &v, &vl) && v == 1);
    CryptMsgClose(h);
    if (fr) CryptReleaseContext(kh, 0);
    CertFreeCertificateContext(rev);

    /* CryptMsgCalculateEncodedLength (data) */
    BYTE cb[64]; DWORD cl = sizeof cb;
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"abc", 3, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, cb, &cl));
    CryptMsgClose(h);
    CHECK(CryptMsgCalculateEncodedLength(ENC, 0, CMSG_DATA, NULL, NULL, 3) == cl);
    CHECK(CryptMsgCalculateEncodedLength(ENC, CMSG_BARE_CONTENT_FLAG, CMSG_DATA, NULL, NULL, 3) == 5);
    CHECK(CryptMsgCalculateEncodedLength(ENC, 0, CMSG_DATA, NULL, NULL, 300) == 4 + 11 + 4 + 4 + 300);   /* 30 82 len, OID, A0 82 len, 04 82 len, content */
    SetLastError(0xdeadbeef);
    CHECK(CryptMsgCalculateEncodedLength(ENC, 0, 9, NULL, NULL, 3) == 0 && GetLastError() == CRYPT_E_INVALID_MSG_TYPE);
    SetLastError(0xdeadbeef);
    CHECK(CryptMsgCalculateEncodedLength(X509_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, 3) == 0 && GetLastError() == E_INVALIDARG);

    /* EncryptedHash is the same in CMSG_SIGNER_INFO and CMSG_CMS_SIGNER_INFO (bug: the CMS form came back byte-reversed) */
    ml = sizeof msg;
    CHECK(CryptSignMessage(&sp, FALSE, 1, one, one_l, msg, &ml));
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    DWORD l1 = 0, l2 = 0;
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE) && CryptMsgGetParam(h, CMSG_SIGNER_INFO_PARAM, 0, NULL, &l1) && CryptMsgGetParam(h, CMSG_CMS_SIGNER_INFO_PARAM, 0, NULL, &l2));
    CMSG_SIGNER_INFO *s1 = malloc(l1); CMSG_CMS_SIGNER_INFO *s2 = malloc(l2);
    CHECK(CryptMsgGetParam(h, CMSG_SIGNER_INFO_PARAM, 0, s1, &l1) && CryptMsgGetParam(h, CMSG_CMS_SIGNER_INFO_PARAM, 0, s2, &l2) &&
          s1->EncryptedHash.cbData == s2->EncryptedHash.cbData && !memcmp(s1->EncryptedHash.pbData, s2->EncryptedHash.pbData, s1->EncryptedHash.cbData));
    /* ... and as in the DER: the message ends with it */
    CHECK(s1->EncryptedHash.cbData < ml && !memcmp(msg + ml - s1->EncryptedHash.cbData, s1->EncryptedHash.pbData, s1->EncryptedHash.cbData));
    free(s1); free(s2);
    CryptMsgClose(h);
    /* bug: CMSG_ENCODED_MESSAGE on a signed encode handle returned success with 0 bytes; Windows has no such parameter there */
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh2 = 0; DWORD spec2 = 0; BOOL fr2 = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(leaf, 0, NULL, &kh2, &spec2, &fr2));
    se.hCryptProv = kh2; se.dwKeySpec = spec2;
    sei.cSigners = 1; sei.cCertEncoded = 0; sei.cCrlEncoded = 0;
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"abc", 3, TRUE));
    ml = sizeof msg; ml2 = sizeof msg2;
    CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    CHECKERR(CryptMsgGetParam(h, CMSG_ENCODED_MESSAGE, 0, msg2, &ml2), CRYPT_E_INVALID_MSG_TYPE);
    CryptMsgClose(h);
    if (fr2) CryptReleaseContext(kh2, 0);

    /* bug: a PE whose security directory points into its headers made the image hash read out of bounds */
    static BYTE pe[0x200];
    memset(pe, 0, sizeof pe);
    pe[0] = 'M'; pe[1] = 'Z'; pe[0x3c] = 0x40;
    memcpy(pe + 0x40, "PE\0\0", 4);
    pe[0x58] = 0x0b; pe[0x59] = 0x01;                           /* PE32 optional header */
    pe[0xd8] = 0x10; pe[0xdc] = 0x10;                           /* IMAGE_DIRECTORY_ENTRY_SECURITY: offset 0x10, size 0x10 */
    pe[0x10] = 0x10; pe[0x16] = 0x02;                           /* a WIN_CERTIFICATE there (dwLength 0x10, PKCS_SIGNED_DATA) */
    char pp[MAX_PATH]; GetTempPathA(MAX_PATH, pp); strcat(pp, "tt_crypt32_badpe.exe");
    HANDLE f = CreateFileA(pp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w;
    WriteFile(f, pe, sizeof pe, &w, NULL);
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    BYTE fh[20]; DWORD fhl = sizeof fh;
    CHECK(CryptCATAdminCalcHashFromFileHandle(f, &fhl, fh, 0) && fhl == 20);
    CloseHandle(f); DeleteFileA(pp);
}


/* ================================================================== CryptMsg: digested, enveloped, streaming, controls */
/* a key pair and an RC4 envelope made by Windows (from Wine's msg tests, which pass on Windows) */
static const BYTE win_keypair[] = {
0x07,0x02,0x00,0x00,0x00,0xa4,0x00,0x00,0x52,0x53,0x41,0x32,0x00,0x04,0x00,
0x00,0x01,0x00,0x01,0x00,0x21,0x65,0x5d,0x97,0x19,0x3f,0xd0,0xd0,0x76,0x5b,
0xb1,0x10,0x4e,0xcc,0x14,0xb5,0x92,0x0f,0x60,0xad,0xb6,0x74,0x8d,0x94,0x50,
0xfd,0x14,0x5e,0xbc,0xf1,0x93,0xbf,0x24,0x21,0x64,0x9d,0xc7,0x77,0x04,0x54,
0xd1,0xbd,0x3e,0xd8,0x3b,0x2a,0x8b,0x95,0x70,0xdf,0x19,0x20,0xed,0x76,0x39,
0xfa,0x64,0x04,0xc6,0xf7,0x33,0x7b,0xaa,0x94,0x67,0x74,0xbc,0x6b,0xd5,0xa7,
0x69,0x99,0x99,0x47,0x88,0xc0,0x7e,0x36,0xf1,0xc5,0x7d,0xa8,0xd8,0x07,0x48,
0xe6,0x05,0x4f,0xf4,0x1f,0x37,0xd7,0xc7,0xa7,0x00,0x20,0xb3,0xe5,0x40,0x17,
0x86,0x43,0x77,0xe0,0x32,0x39,0x11,0x9c,0xd9,0xd8,0x53,0x9b,0x45,0x42,0x54,
0x65,0xca,0x15,0xbe,0xb2,0x44,0xf1,0xd0,0xf3,0xb6,0x4a,0x19,0xc8,0x3d,0x33,
0x63,0x93,0x4f,0x7c,0x67,0xc6,0x58,0x6d,0xf6,0xb7,0x20,0xd8,0x30,0xcc,0x52,
0xaa,0x68,0x66,0xf6,0x86,0xf8,0xe0,0x3a,0x73,0x0e,0x9d,0xc5,0x03,0x60,0x9e,
0x08,0xe9,0x5e,0xd4,0x5e,0xcc,0xbb,0xc1,0x48,0xad,0x9d,0xbb,0xfb,0x26,0x61,
0xa8,0x0e,0x9c,0xba,0xf1,0xd0,0x0b,0x5f,0x87,0xd4,0xb5,0xd2,0xdf,0x41,0xcb,
0x7a,0xec,0xb5,0x87,0x59,0x6a,0x9d,0xb3,0x6c,0x06,0xee,0x1f,0xc5,0xae,0x02,
0xa8,0x7f,0x33,0x6e,0x30,0x50,0x6d,0x65,0xd0,0x1f,0x00,0x47,0x43,0x25,0x90,
0x4a,0xa8,0x74,0x8c,0x23,0x8b,0x15,0x8a,0x74,0xd2,0x03,0xa6,0x1c,0xc1,0x7e,
0xbb,0xb1,0xa6,0x80,0x05,0x2b,0x62,0xfb,0x89,0xe5,0xba,0xc6,0xcc,0x12,0xce,
0xa8,0xe9,0xc4,0xb5,0x9d,0xd8,0x11,0xdd,0x95,0x90,0x71,0xb0,0xfe,0xaa,0x14,
0xce,0xd5,0xd0,0x5a,0x88,0x47,0xda,0x31,0xda,0x26,0x11,0x66,0xd1,0xd5,0xc5,
0x1b,0x08,0xbe,0xc6,0xf3,0x15,0xbf,0x80,0x78,0xcf,0x55,0xe0,0x61,0xee,0xf5,
0x71,0x1e,0x2f,0x0e,0xb3,0x67,0xf7,0xa1,0x86,0x04,0xcf,0x4b,0xc1,0x2f,0x94,
0x73,0xd1,0x5d,0x0c,0xee,0x10,0x58,0xbb,0x74,0x0c,0x61,0x02,0x15,0x69,0x68,
0xe0,0x21,0x3e,0xa6,0x27,0x22,0x8c,0xc8,0x61,0xbc,0xba,0xa9,0x4b,0x2e,0x71,
0x77,0x74,0xdc,0x63,0x05,0x32,0x7a,0x93,0x4f,0xbf,0xc7,0xa5,0x3a,0xe3,0x25,
0x4d,0x67,0xcf,0x78,0x1b,0x85,0x22,0x6c,0xfe,0x5c,0x34,0x0e,0x27,0x12,0xbc,
0xd5,0x33,0x1a,0x75,0x8a,0x9c,0x40,0x39,0xe8,0xa0,0xc9,0xae,0xf8,0xaf,0x9a,
0xc6,0x62,0x47,0xf3,0x5b,0xdf,0x5e,0xcd,0xc6,0xc0,0x5c,0xd7,0x0e,0x04,0x64,
0x3d,0xdd,0x57,0xef,0xf6,0xcd,0xdf,0xd2,0x7e,0x17,0x6c,0x0a,0x47,0x5e,0x77,
0x4b,0x02,0x49,0x78,0xc0,0xf7,0x09,0x6e,0xdf,0x96,0x04,0x51,0x74,0x3d,0x68,
0x99,0x43,0x8e,0x03,0x16,0x46,0xa4,0x04,0x84,0x01,0x6e,0xd4,0xca,0x5c,0xab,
0xb0,0xd3,0x82,0xf1,0xb9,0xba,0x51,0x99,0x03,0xe9,0x7f,0xdf,0x30,0x3b,0xf9,
0x18,0xbb,0x80,0x7f,0xf0,0x89,0xbb,0x6d,0x98,0x95,0xb7,0xfd,0xd8,0xdf,0xed,
0xf3,0x16,0x6f,0x96,0x4f,0xfd,0x54,0x66,0x6d,0x90,0xba,0xf5,0xcc,0xce,0x01,
0x34,0x34,0x51,0x07,0x66,0x20,0xfb,0x4a,0x3c,0x7e,0x19,0xf8,0x8e,0x35,0x0e,
0x07,0x48,0x74,0x38,0xd2,0x18,0xaa,0x2e,0x90,0x5e,0x0e,0xcc,0x50,0x6e,0x71,
0x6f,0x54,0xdb,0xbf,0x7b,0xb4,0xf4,0x79,0x6a,0x21,0xa3,0x6d,0xdf,0x61,0xc0,
0x8f,0xb3,0xb6,0xe1,0x8a,0x65,0x21,0x6e,0xf6,0x5b,0x80,0xf0,0xfb,0x28,0x87,
0x13,0x06,0xd6,0xbc,0x28,0x5c,0xda,0xc5,0x13,0x13,0x44,0x8d,0xf4,0xa8,0x7b,
0x5c,0x2a,0x7f,0x11,0x16,0x4e,0x52,0x41,0xe9,0xe7,0x8e };
static const BYTE win_enveloped_rc4[] = {
0x30,0x81,0xf2,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x03,0xa0,
0x81,0xe4,0x30,0x81,0xe1,0x02,0x01,0x00,0x31,0x81,0xba,0x30,0x81,0xb7,0x02,
0x01,0x00,0x30,0x20,0x30,0x0c,0x31,0x0a,0x30,0x08,0x06,0x03,0x55,0x04,0x03,
0x13,0x01,0x4e,0x02,0x10,0x63,0x75,0x75,0x7a,0x53,0x36,0xa9,0xba,0x41,0xa5,
0xcc,0x01,0x7f,0x76,0x4c,0xd9,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,
0x0d,0x01,0x01,0x01,0x05,0x00,0x04,0x81,0x80,0xc2,0x0d,0x59,0x87,0xb3,0x65,
0xd2,0x64,0xcd,0xba,0xe3,0xaf,0x1e,0xa1,0xd3,0xdd,0xb3,0x53,0xfc,0x2f,0xae,
0xdc,0x6d,0x2a,0x81,0x84,0x38,0x6f,0xdf,0x81,0xb1,0x65,0xba,0xac,0x59,0xb1,
0x19,0x12,0x3f,0xde,0x12,0xce,0x77,0x42,0x71,0x67,0xa9,0x78,0x38,0x95,0x51,
0xbb,0x66,0x78,0xbf,0xaf,0x0a,0x98,0x4b,0xba,0xa5,0xf0,0x8b,0x9f,0xef,0xcf,
0x40,0x05,0xa1,0xd6,0x10,0xae,0xbf,0xb9,0xbd,0x4d,0x22,0x39,0x33,0x63,0x2b,
0x0b,0xd3,0x0c,0xb5,0x4b,0xe8,0xfe,0x15,0xa8,0xa5,0x2c,0x86,0x33,0x80,0x6e,
0x4c,0x7a,0x99,0x3c,0x6b,0x4b,0x60,0xfd,0x8e,0xb2,0xf3,0x82,0x2f,0x3e,0x1e,
0xba,0xb9,0x78,0x24,0x32,0xab,0xa4,0x10,0x1a,0x38,0x94,0x10,0x8d,0xf8,0x70,
0x3e,0x4e,0x30,0x1f,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x01,
0x30,0x0c,0x06,0x08,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x03,0x04,0x05,0x00,0x80,
0x04,0x5f,0x80,0xf2,0x17 };

struct acc { BYTE buf[16384]; DWORD n; int calls, finals, fail_at; };
static BOOL WINAPI acc_out(const void *arg, BYTE *pb, DWORD cb, BOOL final)
{
    struct acc *a = (struct acc *)arg;
    a->calls++;
    if (a->fail_at && a->calls == a->fail_at) { SetLastError(ERROR_CANCELLED); return FALSE; }
    if (final) a->finals++;
    if (cb && a->n + cb <= sizeof a->buf) { memcpy(a->buf + a->n, pb, cb); a->n += cb; }
    return TRUE;
}
static BYTE big_content[3000];
/* decodes a whole message, returns the handle (NULL on failure) */
static HCRYPTMSG dec(const BYTE *m, DWORD n, DWORD flags)
{
    HCRYPTMSG h = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, flags, 0, 0, NULL, NULL);
    if (h && !CryptMsgUpdate(h, m, n, TRUE)) { DWORD e = GetLastError(); CryptMsgClose(h); SetLastError(e); return NULL; }
    return h;
}
static DWORD param_dword(HCRYPTMSG h, DWORD p)
{
    DWORD v = 0xdeadbeef, l = sizeof v;
    if (!CryptMsgGetParam(h, p, 0, &v, &l)) return 0xdeadbeef;
    return v;
}
static void test_cmsg_hashed(void)
{
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    CMSG_HASHED_ENCODE_INFO hi = { sizeof hi, 0, { (LPSTR)szOID_NIST_sha256, { 0, NULL } }, NULL };
    BYTE msg[512], buf[512], want[32]; DWORD ml = sizeof msg, l, wl = sizeof want;
    CHECK(CryptHashCertificate(0, CALG_SHA_256, 0, (const BYTE *)"hello", 5, want, &wl) && wl == 32);
    HCRYPTMSG h = CryptMsgOpenToEncode(ENC, 0, CMSG_HASHED, &hi, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"hello", 5, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    CHECK(param_dword(h, CMSG_VERSION_PARAM) == 0);
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_COMPUTED_HASH_PARAM, 0, buf, &l) && l == 32 && memeq(buf, want, 32));
    CHECKERR(CryptMsgGetParam(h, CMSG_TYPE_PARAM, 0, buf, &l), CRYPT_E_INVALID_MSG_TYPE);   /* encoded messages have no type parameter */
    CHECKERR(CryptMsgGetParam(h, CMSG_HASH_DATA_PARAM, 0, buf, &l), CRYPT_E_INVALID_MSG_TYPE);
    CHECKERR(CryptMsgUpdate(h, (const BYTE *)"x", 1, TRUE), CRYPT_E_MSG_ERROR);
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_HASH, NULL), E_INVALIDARG);
    CryptMsgClose(h);
    h = dec(msg, ml, 0);
    CHECK(h && param_dword(h, CMSG_TYPE_PARAM) == CMSG_HASHED && param_dword(h, CMSG_VERSION_PARAM) == 0);
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 5 && memeq(buf, "hello", 5));
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_HASH_DATA_PARAM, 0, buf, &l) && l == 32 && memeq(buf, want, 32));
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_HASH_ALGORITHM_PARAM, 0, buf, &l) && !strcmp(((CRYPT_ALGORITHM_IDENTIFIER *)buf)->pszObjId, szOID_NIST_sha256) &&
                          ((CRYPT_ALGORITHM_IDENTIFIER *)buf)->Parameters.cbData == 0);   /* NULL parameters are left out */
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_INNER_CONTENT_TYPE_PARAM, 0, buf, &l) && !strcmp((char *)buf, szOID_RSA_data));
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_HASH, NULL));
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, buf), CRYPT_E_INVALID_MSG_TYPE);
    CHECKERR(CryptMsgGetParam(h, CMSG_SIGNER_COUNT_PARAM, 0, buf, &l), CRYPT_E_INVALID_MSG_TYPE);
    CryptMsgClose(h);
    /* a changed content no longer matches its digest */
    BYTE bad[512]; memcpy(bad, msg, ml);
    for (DWORD i = 0; i + 5 <= ml; i++) if (memeq(bad + i, "hello", 5)) { bad[i] = 'j'; break; }
    h = dec(bad, ml, 0);
    CHECK(h != NULL);
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_HASH, NULL), CRYPT_E_HASH_VALUE);
    CryptMsgClose(h);
    /* detached: the content follows the message */
    h = CryptMsgOpenToEncode(ENC, CMSG_DETACHED_FLAG, CMSG_HASHED, &hi, NULL, NULL);
    ml = sizeof msg;
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"hel", 3, FALSE) && CryptMsgUpdate(h, (const BYTE *)"lo", 2, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    CryptMsgClose(h);
    h = dec(msg, ml, CMSG_DETACHED_FLAG);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"he", 2, FALSE) && CryptMsgUpdate(h, (const BYTE *)"llo", 3, TRUE));
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_HASH, NULL));
    CHECKERR(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l), CRYPT_E_INVALID_MSG_TYPE);   /* detached: no content in it */
    CryptMsgClose(h);
    h = dec(msg, ml, CMSG_DETACHED_FLAG);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"hellO", 5, TRUE));
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_HASH, NULL), CRYPT_E_HASH_VALUE);
    CryptMsgClose(h);
    /* misuse */
    hi.HashAlgorithm.pszObjId = (LPSTR)"1.2.3.4";
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_HASHED, &hi, NULL, NULL), CRYPT_E_UNKNOWN_ALGO);
    hi.HashAlgorithm.pszObjId = NULL;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_HASHED, &hi, NULL, NULL), CRYPT_E_UNKNOWN_ALGO);
    hi.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256; hi.cbSize = 4;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_HASHED, &hi, NULL, NULL), E_INVALIDARG);
    hi.cbSize = sizeof hi;
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_HASHED, &hi, NULL, NULL);
    CHECKERR(CryptMsgGetParam(h, CMSG_VERSION_PARAM, 0, buf, &l), CRYPT_E_MSG_ERROR);   /* before the final update */
    CHECKERR(CryptMsgUpdate(h, (const BYTE *)"a", 1, FALSE), CRYPT_E_MSG_ERROR);       /* not detached: final updates only */
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_COMPUTED_HASH_PARAM, 0, buf, &l));  /* this ends the hash ... */
    CHECKERR(CryptMsgUpdate(h, (const BYTE *)"a", 1, TRUE), CRYPT_E_MSG_ERROR);        /* ... so updates fail, but the message is final */
    CHECK(param_dword(h, CMSG_VERSION_PARAM) == 0);
    CryptMsgClose(h);
    h = CryptMsgOpenToDecode(ENC, 0, CMSG_HASHED, 0, NULL, NULL);
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_HASH, NULL), STATUS_ACCESS_VIOLATION);   /* Windows faults on an empty message */
    CryptMsgClose(h);
}
/* encrypts content for recipients, decodes the result */
static HCRYPTMSG envelope(const char *alg, void *aux, DWORD n, PCERT_INFO *rec, const BYTE *data, DWORD dl, BYTE *out, DWORD *ol)
{
    CMSG_ENVELOPED_ENCODE_INFO ei; memset(&ei, 0, sizeof ei);
    ei.cbSize = sizeof ei; ei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)alg; ei.pvEncryptionAuxInfo = aux; ei.cRecipients = n; ei.rgpRecipients = rec;
    HCRYPTMSG h = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_ENVELOPED, &ei, NULL, NULL);
    if (!h) return NULL;
    BOOL ok = CryptMsgUpdate(h, data, dl, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, out, ol);
    CryptMsgClose(h);
    return ok ? dec(out, *ol, 0) : NULL;
}
static void test_cmsg_enveloped(PCCERT_CONTEXT leaf)
{
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh = 0; DWORD spec = 0; BOOL fr = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(leaf, 0, NULL, &kh, &spec, &fr));
    PCCERT_CONTEXT rev = CertCreateCertificateContext(X509_ASN_ENCODING, fx_rev_der, sizeof fx_rev_der);
    PCERT_INFO rec[2] = { leaf->pCertInfo, rev->pCertInfo };
    static const struct { const char *oid; DWORD bits, block; } algs[] = {
        { szOID_RSA_RC2CBC, 0, 8 }, { szOID_RSA_RC2CBC, 40, 8 }, { szOID_RSA_RC4, 0, 0 }, { szOID_OIWSEC_desCBC, 0, 8 },
        { szOID_RSA_DES_EDE3_CBC, 0, 8 }, { szOID_NIST_AES128_CBC, 0, 16 }, { szOID_NIST_AES256_CBC, 0, 16 },
    };
    static BYTE msg[8192], buf[8192]; DWORD ml, l;
    for (int i = 0; i < (int)(sizeof algs / sizeof algs[0]); i++) {
        CMSG_RC2_AUX_INFO aux = { sizeof aux, algs[i].bits };
        ml = sizeof msg;
        HCRYPTMSG h = envelope(algs[i].oid, algs[i].bits ? &aux : NULL, 2, rec, (const BYTE *)"secret content", 14, msg, &ml);
        CHECK(h != NULL);
        if (!h) continue;
        CHECK(param_dword(h, CMSG_TYPE_PARAM) == CMSG_ENVELOPED && param_dword(h, CMSG_RECIPIENT_COUNT_PARAM) == 2 && param_dword(h, CMSG_VERSION_PARAM) == 0);
        l = sizeof buf;
        CHECK(CryptMsgGetParam(h, CMSG_ENVELOPE_ALGORITHM_PARAM, 0, buf, &l) && !strcmp(((CRYPT_ALGORITHM_IDENTIFIER *)buf)->pszObjId, algs[i].oid));
        l = sizeof buf;
        CHECK(CryptMsgGetParam(h, CMSG_RECIPIENT_INFO_PARAM, 1, buf, &l) && CertCompareCertificate(X509_ASN_ENCODING, (PCERT_INFO)buf, rev->pCertInfo));
        CHECKERR(CryptMsgGetParam(h, CMSG_RECIPIENT_INFO_PARAM, 2, buf, &l), CRYPT_E_INVALID_INDEX);
        CHECKERR(CryptMsgGetParam(h, CMSG_RECIPIENT_INDEX_PARAM, 0, buf, &l), CRYPT_E_NOT_DECRYPTED);
        l = sizeof buf;   /* before decrypting: the ciphertext (as Windows) */
        CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && (algs[i].block ? l == 16 : l == 14) && !memeq(buf, "secret content", 14));
        CMSG_CTRL_DECRYPT_PARA dp = { sizeof dp, kh, spec, 0 };
        CHECK(CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp));
        l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 14 && memeq(buf, "secret content", 14));
        CHECK(param_dword(h, CMSG_RECIPIENT_INDEX_PARAM) == 0);
        CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp), CRYPT_E_ALREADY_DECRYPTED);
        CryptMsgClose(h);
    }
    /* the wrong recipient's key: the content key decrypts to garbage and the padding check fails */
    HCRYPTPROV other = 0; HCRYPTKEY ok_ = 0;
    CHECK(CryptAcquireContextW(&other, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) && CryptGenKey(other, AT_KEYEXCHANGE, 2048 << 16, &ok_));
    ml = sizeof msg;
    HCRYPTMSG h = envelope(szOID_NIST_AES128_CBC, NULL, 1, rec, (const BYTE *)"secret content", 14, msg, &ml);
    CMSG_CTRL_DECRYPT_PARA dp = { sizeof dp, other, AT_KEYEXCHANGE, 0 };
    SetLastError(0xdeadbeef);
    CHECK(h && !CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp));
    dp.hCryptProv = kh; dp.dwKeySpec = spec; dp.dwRecipientIndex = 1;
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp), CRYPT_E_INVALID_INDEX);
    dp.dwRecipientIndex = 0; dp.hCryptProv = 0;
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp), ERROR_INVALID_PARAMETER);
    dp.hCryptProv = kh; dp.cbSize = 4;
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp), E_INVALIDARG);
    dp.cbSize = sizeof dp;
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp));   /* a failed attempt does not spoil the message */
    CryptMsgClose(h);
    /* bug: a content key of the right size but wrong (another message's) failed the padding check and lost the
     * ciphertext, so the right key could no longer decrypt */
    static BYTE msg2[8192]; DWORD ml2 = sizeof msg2;
    HCRYPTMSG h2 = envelope(szOID_NIST_AES128_CBC, NULL, 1, rec, (const BYTE *)"other content", 13, msg2, &ml2);
    ml = sizeof msg;
    h = envelope(szOID_NIST_AES128_CBC, NULL, 1, rec, (const BYTE *)"secret content", 14, msg, &ml);
    l = sizeof buf;
    CHECK(h && h2 && CryptMsgGetParam(h2, CMSG_CMS_RECIPIENT_INFO_PARAM, 0, buf, &l));
    if (h && h2) {
        CMSG_CTRL_KEY_TRANS_DECRYPT_PARA wk = { sizeof wk, kh, spec, ((CMSG_CMS_RECIPIENT_INFO *)buf)->pKeyTrans, 0 };
        if (!CryptMsgControl(h, 0, CMSG_CTRL_KEY_TRANS_DECRYPT, &wk)) {   /* (garbage with valid padding: 1 in ~256, then nothing to check) */
            CHECK(GetLastError() == NTE_BAD_DATA);
            CHECK(CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp));
            static BYTE pt[64]; DWORD ptl = sizeof pt;
            CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, pt, &ptl) && ptl == 14 && memeq(pt, "secret content", 14));
        }
    }
    CryptMsgClose(h); CryptMsgClose(h2);
    CryptDestroyKey(ok_); CryptReleaseContext(other, 0);
    /* empty content: one block of padding */
    ml = sizeof msg;
    h = envelope(szOID_NIST_AES256_CBC, NULL, 1, rec, NULL, 0, msg, &ml);
    l = sizeof buf; CHECK(h && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 16);
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp));
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 0);
    CryptMsgClose(h);
    /* CMS recipients: key identifier (version 2), RSA-OAEP; CMSG_CTRL_KEY_TRANS_DECRYPT */
    CMSG_KEY_TRANS_RECIPIENT_ENCODE_INFO kt[2]; memset(kt, 0, sizeof kt);
    BYTE kid[] = { 1, 2, 3, 4, 5 };
    for (int i = 0; i < 2; i++) { kt[i].cbSize = sizeof kt[i]; kt[i].RecipientPublicKey = leaf->pCertInfo->SubjectPublicKeyInfo.PublicKey; }
    kt[0].KeyEncryptionAlgorithm.pszObjId = (LPSTR)szOID_RSA_RSA; kt[0].RecipientId.dwIdChoice = CERT_ID_KEY_IDENTIFIER; kt[0].RecipientId.KeyId.cbData = 5; kt[0].RecipientId.KeyId.pbData = kid;
    kt[1].KeyEncryptionAlgorithm.pszObjId = (LPSTR)szOID_RSAES_OAEP; kt[1].RecipientId.dwIdChoice = CERT_ID_ISSUER_SERIAL_NUMBER;
    kt[1].RecipientId.IssuerSerialNumber.Issuer = leaf->pCertInfo->Issuer; kt[1].RecipientId.IssuerSerialNumber.SerialNumber = leaf->pCertInfo->SerialNumber;
    CMSG_RECIPIENT_ENCODE_INFO re[2] = { { CMSG_KEY_TRANS_RECIPIENT, { &kt[0] } }, { CMSG_KEY_TRANS_RECIPIENT, { &kt[1] } } };
    BYTE av[] = { 0x04, 0x01, 0x07 }; CRYPT_ATTR_BLOB ab = { 3, av }; CRYPT_ATTRIBUTE ua = { (LPSTR)"1.2.3.4", 1, &ab };
    CERT_BLOB oc = { leaf->cbCertEncoded, leaf->pbCertEncoded };
    CMSG_ENVELOPED_ENCODE_INFO ei; memset(&ei, 0, sizeof ei);
    ei.cbSize = sizeof ei; ei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC; ei.cRecipients = 2; ei.rgCmsRecipients = re;
    ei.cUnprotectedAttr = 1; ei.rgUnprotectedAttr = &ua; ei.cCertEncoded = 1; ei.rgCertEncoded = &oc;
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL);
    ml = sizeof msg;
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"cms", 3, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    CryptMsgClose(h);
    h = dec(msg, ml, 0);
    CHECK(h && param_dword(h, CMSG_VERSION_PARAM) == 2 && param_dword(h, CMSG_CMS_RECIPIENT_COUNT_PARAM) == 2 && param_dword(h, CMSG_CERT_COUNT_PARAM) == 1);
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_UNPROTECTED_ATTR_PARAM, 0, buf, &l) && ((CRYPT_ATTRIBUTES *)buf)->cAttr == 1);
    l = sizeof buf;
    CHECK(CryptMsgGetParam(h, CMSG_CMS_RECIPIENT_INFO_PARAM, 0, buf, &l));
    CMSG_CMS_RECIPIENT_INFO *ri = (CMSG_CMS_RECIPIENT_INFO *)buf;
    CHECK(ri->dwRecipientChoice == CMSG_KEY_TRANS_RECIPIENT && ri->pKeyTrans->dwVersion == 2 && ri->pKeyTrans->RecipientId.dwIdChoice == CERT_ID_KEY_IDENTIFIER &&
          ri->pKeyTrans->RecipientId.KeyId.cbData == 5 && memeq(ri->pKeyTrans->RecipientId.KeyId.pbData, kid, 5));
    static BYTE buf2[4096]; DWORD l2 = sizeof buf2;
    CHECK(CryptMsgGetParam(h, CMSG_CMS_RECIPIENT_INFO_PARAM, 1, buf2, &l2));
    CMSG_CMS_RECIPIENT_INFO *ri2 = (CMSG_CMS_RECIPIENT_INFO *)buf2;
    CHECK(!strcmp(ri2->pKeyTrans->KeyEncryptionAlgorithm.pszObjId, szOID_RSAES_OAEP));
    /* bug: OAEP without caller parameters was written with NULL parameters (05 00), which RFC 4055
     * does not allow and OpenSSL refuses; the defaults are an empty SEQUENCE */
    CHECK(ri2->pKeyTrans->KeyEncryptionAlgorithm.Parameters.cbData == 2 && memeq(ri2->pKeyTrans->KeyEncryptionAlgorithm.Parameters.pbData, "\x30\x00", 2));
    CMSG_CTRL_KEY_TRANS_DECRYPT_PARA kd = { sizeof kd, kh, spec, ri2->pKeyTrans, 1 };
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_KEY_TRANS_DECRYPT, &kd));
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 3 && memeq(buf, "cms", 3));
    CHECK(param_dword(h, CMSG_CMS_RECIPIENT_INDEX_PARAM) == 1);
    CryptMsgClose(h);
    /* an envelope made by Windows (RC4 key transported to a 512-bit key) */
    HCRYPTPROV wp = 0; HCRYPTKEY wk = 0;
    CHECK(CryptAcquireContextW(&wp, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) && CryptImportKey(wp, win_keypair, sizeof win_keypair, 0, 0, &wk));
    h = dec(win_enveloped_rc4, sizeof win_enveloped_rc4, 0);
    CMSG_CTRL_DECRYPT_PARA wd = { sizeof wd, wp, 0, 0 };
    CHECK(h && CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &wd));
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 4 && memeq(buf, "\x01\x02\x03\x04", 4));
    CryptMsgClose(h);
    CryptDestroyKey(wk); CryptReleaseContext(wp, 0);
    /* misuse of CryptMsgOpenToEncode */
    memset(&ei, 0, sizeof ei); ei.cbSize = sizeof ei;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL), CRYPT_E_UNKNOWN_ALGO);
    ei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)"1.2.3";
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL), CRYPT_E_UNKNOWN_ALGO);
    ei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC; ei.cRecipients = 1;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL), E_INVALIDARG);   /* recipients without the array */
    ei.cbSize = 8;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL), E_INVALIDARG);
    CMSG_RC2_AUX_INFO bad_aux = { sizeof bad_aux, 41 };
    ei.cbSize = sizeof ei; ei.cRecipients = 0; ei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_RSA_RC2CBC; ei.pvEncryptionAuxInfo = &bad_aux;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL), E_INVALIDARG);   /* not a whole number of bytes */
    /* a decoded message of another type */
    h = CryptMsgOpenToDecode(ENC, 0, CMSG_SIGNED, 0, NULL, NULL);
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp), CRYPT_E_INVALID_MSG_TYPE);
    CryptMsgClose(h);
    CertFreeCertificateContext(rev);
    if (fr) CryptReleaseContext(kh, 0);
}
static void test_cmsg_streaming(PCCERT_CONTEXT leaf)
{
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    static struct acc a, b;
    for (int i = 0; i < (int)sizeof big_content; i++) big_content[i] = (BYTE)(i * 7 + 3);
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh = 0; DWORD spec = 0; BOOL fr = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(leaf, 0, NULL, &kh, &spec, &fr));
    CMSG_SIGNER_ENCODE_INFO se; memset(&se, 0, sizeof se);
    se.cbSize = sizeof se; se.pCertInfo = leaf->pCertInfo; se.hCryptProv = kh; se.dwKeySpec = spec; se.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    CERT_BLOB cert = { leaf->cbCertEncoded, leaf->pbCertEncoded };
    CMSG_SIGNED_ENCODE_INFO sei; memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei; sei.cSigners = 1; sei.rgSigners = &se; sei.cCertEncoded = 1; sei.rgCertEncoded = &cert;
    static BYTE buf[16384]; DWORD l;
    /* signed, streamed out (indefinite lengths around the content, definite and indefinite content) */
    for (int mode = 0; mode < 4; mode++) {
        DWORD flags = mode == 2 ? CMSG_DETACHED_FLAG : mode == 3 ? CMSG_BARE_CONTENT_FLAG : 0;
        memset(&a, 0, sizeof a);
        CMSG_STREAM_INFO si = { mode == 1 ? (DWORD)sizeof big_content : CMSG_INDEFINITE_LENGTH, acc_out, &a };
        HCRYPTMSG h = CryptMsgOpenToEncode(ENC, flags, CMSG_SIGNED, &sei, NULL, &si);
        CHECK(h && CryptMsgUpdate(h, big_content, 1000, FALSE) && CryptMsgUpdate(h, big_content + 1000, 0, FALSE) && CryptMsgUpdate(h, big_content + 1000, 2000, TRUE));
        CHECKERR(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l), E_INVALIDARG);   /* streamed: nothing to get */
        CHECKERR(CryptMsgUpdate(h, big_content, 1, TRUE), CRYPT_E_MSG_ERROR);
        CryptMsgClose(h);
        CHECK(a.finals == 1 && (mode == 2 ? a.n < sizeof big_content : a.n > sizeof big_content));
        HCRYPTMSG d = CryptMsgOpenToDecode(ENC, flags & CMSG_DETACHED_FLAG, mode == 3 ? CMSG_SIGNED : 0, 0, NULL, NULL);
        CHECK(d && CryptMsgUpdate(d, a.buf, a.n, TRUE));
        if (mode == 2) CHECK(CryptMsgUpdate(d, big_content, sizeof big_content, TRUE));
        else { l = sizeof buf; CHECK(CryptMsgGetParam(d, CMSG_CONTENT_PARAM, 0, buf, &l) && l == sizeof big_content && memeq(buf, big_content, l)); }
        CHECK(CryptMsgControl(d, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo));
        CryptMsgClose(d);
        if (mode != 0) continue;
        /* decoded streamed, byte by byte: the content comes through the callback */
        memset(&b, 0, sizeof b);
        CMSG_STREAM_INFO so = { 0, acc_out, &b };
        d = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &so);
        BOOL ok = d != NULL;
        for (DWORD i = 0; ok && i < a.n; i++) ok = CryptMsgUpdate(d, a.buf + i, 1, FALSE);
        CHECK(ok && CryptMsgUpdate(d, NULL, 0, TRUE));
        CHECK(b.n == sizeof big_content && memeq(b.buf, big_content, b.n) && b.finals == 1);
        CHECK(param_dword(d, CMSG_SIGNER_COUNT_PARAM) == 1);
        CHECK(CryptMsgControl(d, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo));
        CryptMsgClose(d);
        /* a truncated message: the final update finds too little */
        d = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &so);
        CHECK(d && CryptMsgUpdate(d, a.buf, a.n - 3, FALSE));
        CHECKERR(CryptMsgUpdate(d, NULL, 0, TRUE), CRYPT_E_STREAM_INSUFFICIENT_DATA);
        CryptMsgClose(d);
        /* non-streamed decoding of a truncated BER message */
        d = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
        CHECKERR(CryptMsgUpdate(d, a.buf, a.n - 3, TRUE), CRYPT_E_ASN1_EOD);
        CryptMsgClose(d);
        /* the callback failing stops the decoding */
        memset(&b, 0, sizeof b); b.fail_at = 1;
        d = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &so);
        CHECKERR(CryptMsgUpdate(d, a.buf, a.n, TRUE), ERROR_CANCELLED);
        CryptMsgClose(d);
    }
    /* the encoder's callback failing */
    memset(&a, 0, sizeof a); a.fail_at = 2;
    CMSG_STREAM_INFO sf = { CMSG_INDEFINITE_LENGTH, acc_out, &a };
    HCRYPTMSG h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, &sf);
    CHECKERR(CryptMsgUpdate(h, big_content, 10, FALSE), ERROR_CANCELLED);
    CryptMsgClose(h);
    /* no callback at all: Windows faults on it (STATUS_ACCESS_VIOLATION) */
    CMSG_STREAM_INFO sn = { CMSG_INDEFINITE_LENGTH, NULL, NULL };
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, &sn);
    CHECKERR(CryptMsgUpdate(h, big_content, 10, FALSE), STATUS_ACCESS_VIOLATION);
    CryptMsgClose(h);
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &sn);
    CHECKERR(CryptMsgUpdate(h, big_content, 10, FALSE), STATUS_ACCESS_VIOLATION);
    CryptMsgClose(h);
    /* enveloped, streamed out and decoded streamed; decryption once the recipients are known */
    PCERT_INFO rec = leaf->pCertInfo;
    CMSG_ENVELOPED_ENCODE_INFO ei; memset(&ei, 0, sizeof ei);
    ei.cbSize = sizeof ei; ei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES256_CBC; ei.cRecipients = 1; ei.rgpRecipients = &rec;
    memset(&a, 0, sizeof a);
    CMSG_STREAM_INFO se2 = { CMSG_INDEFINITE_LENGTH, acc_out, &a };
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, &se2);
    CHECK(h && CryptMsgUpdate(h, big_content, 1001, FALSE) && CryptMsgUpdate(h, big_content + 1001, 1999, TRUE));
    CryptMsgClose(h);
    CHECK(a.finals == 1);
    HCRYPTMSG d = dec(a.buf, a.n, 0);
    CMSG_CTRL_DECRYPT_PARA dp = { sizeof dp, kh, spec, 0 };
    CHECK(d && CryptMsgControl(d, 0, CMSG_CTRL_DECRYPT, &dp));
    l = sizeof buf; CHECK(CryptMsgGetParam(d, CMSG_CONTENT_PARAM, 0, buf, &l) && l == sizeof big_content && memeq(buf, big_content, l));
    CryptMsgClose(d);
    memset(&b, 0, sizeof b);
    CMSG_STREAM_INFO so = { 0, acc_out, &b };
    d = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &so);
    DWORD at = 16;
    CHECK(d && CryptMsgUpdate(d, a.buf, 16, FALSE));
    CHECKERR(CryptMsgControl(d, 0, CMSG_CTRL_DECRYPT, &dp), CRYPT_E_STREAM_MSG_NOT_READY);   /* the recipients have not come */
    CHECKERR(CryptMsgGetParam(d, CMSG_RECIPIENT_COUNT_PARAM, 0, buf, &l), CRYPT_E_STREAM_MSG_NOT_READY);
    while (at < a.n && param_dword(d, CMSG_RECIPIENT_COUNT_PARAM) == 0xdeadbeef) { CHECK(CryptMsgUpdate(d, a.buf + at, 16, FALSE)); at += 16; }
    CHECK(param_dword(d, CMSG_RECIPIENT_COUNT_PARAM) == 0xdeadbeef ? 0 : 1);
    CHECK(CryptMsgControl(d, 0, CMSG_CTRL_DECRYPT, &dp));
    CHECK(CryptMsgUpdate(d, a.buf + at, a.n - at, TRUE));
    CHECK(b.n == sizeof big_content && memeq(b.buf, big_content, b.n) && b.finals == 1);
    CryptMsgClose(d);
    /* data, streamed both ways */
    memset(&a, 0, sizeof a);
    CMSG_STREAM_INFO sd = { CMSG_INDEFINITE_LENGTH, acc_out, &a };
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, &sd);
    CHECK(h && CryptMsgUpdate(h, big_content, 100, FALSE) && CryptMsgUpdate(h, big_content + 100, 50, TRUE));
    CryptMsgClose(h);
    memset(&b, 0, sizeof b);
    d = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &so);
    CHECK(d && CryptMsgUpdate(d, a.buf, 7, FALSE) && CryptMsgUpdate(d, a.buf + 7, a.n - 7, TRUE));
    CHECK(b.n == 150 && memeq(b.buf, big_content, 150) && b.finals == 1 && param_dword(d, CMSG_TYPE_PARAM) == CMSG_DATA);
    CryptMsgClose(d);
    if (fr) CryptReleaseContext(kh, 0);
}
/* CertVerifyCTLUsage (W19-59): a list of `inter`, signed by `leaf`, whose certificate is in the message */
static void test_ctl_usage(PCCERT_CONTEXT leaf, PCCERT_CONTEXT inter, CMSG_SIGNER_ENCODE_INFO *signer_info)
{
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    enum { LISTED, OTHER, CHANGED };            /* subjects: inter, leaf, the hash in the list that was changed after signing */
    enum { NONE = -1, LIST, EMPTY, BAD_LIST, EXPIRED, SIGNER, STRANGER, STORES };
    static const struct { DWORD type; int subject, usage, store, flags, signers; DWORD err; } row[] = {
        /* recorded on Windows 11 26100, x64 = x86 (sweep265, q1440.ctl) */
        { 2, LISTED, 0, LIST, 0, NONE, 0 },
        { 2, OTHER, 0, LIST, 0, NONE, 0x8009202A },
        { 2, OTHER, 1, LIST, 0, NONE, 0x80092028 },
        { 2, OTHER, 0, EMPTY, 0, NONE, 0x80092028 },
        { 2, OTHER, 0, NONE, 0, NONE, 0x80092028 },
        { 2, OTHER, 0, LIST, 2 /* CERT_VERIFY_TRUSTED_SIGNERS_FLAG */, NONE, 0x8009202B },
        { 2, LISTED, 0, LIST, 2, NONE, 0x8009202B },
        { 1, LISTED, 0, LIST, 0, NONE, 0 },
        { 1, OTHER, 0, LIST, 0, NONE, 0x8009202A },
        { 3, OTHER, 0, LIST, 0, NONE, 0x8009202A },
        { 0, OTHER, 0, LIST, 0, NONE, 0x8009202A },
        { 2, LISTED, 1, LIST, 0, NONE, 0x80092028 },
        /* documented: the signer is in a store of the caller, or another certificate is */
        { 2, LISTED, 0, LIST, 2, SIGNER, 0 },
        { 2, OTHER, 0, LIST, 2, SIGNER, 0x8009202A },
        { 2, LISTED, 0, LIST, 2, STRANGER, 0x8009202B },
        /* the signature does not fit the list */
        { 1, CHANGED, 0, BAD_LIST, 0, NONE, 0x8009202B },
        { 1, CHANGED, 0, BAD_LIST, 2, SIGNER, 0x8009202B },
        /* NextUpdate is over (W19-59b): not taken without CERT_VERIFY_NO_TIME_CHECK_FLAG; the code is not recorded */
        { 2, LISTED, 0, EXPIRED, 0, NONE, 0x80092028 },
        { 2, LISTED, 0, EXPIRED, 4 /* CERT_VERIFY_NO_TIME_CHECK_FLAG */, NONE, 0 },
    };
    BYTE hash[3][20]; DWORD n = 20;
    CHECK(CertGetCertificateContextProperty(inter, CERT_SHA1_HASH_PROP_ID, hash[LISTED], &n) && CertGetCertificateContextProperty(leaf, CERT_SHA1_HASH_PROP_ID, hash[OTHER], &n));
    memcpy(hash[CHANGED], hash[LISTED], 20); hash[CHANGED][7] ^= 1;
    LPSTR use[2] = { (LPSTR)"1.2.3.1440", (LPSTR)"1.2.3.1441" };
    CTL_ENTRY ent = { { 20, hash[LISTED] }, 0, NULL };
    CTL_INFO ci; memset(&ci, 0, sizeof ci);
    ci.dwVersion = CTL_V1; ci.SubjectUsage.cUsageIdentifier = 1; ci.SubjectUsage.rgpszUsageIdentifier = use;
    GetSystemTimeAsFileTime(&ci.ThisUpdate);
    ci.SubjectAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1; ci.cCTLEntry = 1; ci.rgCTLEntry = &ent;
    CERT_BLOB cb = { leaf->cbCertEncoded, leaf->pbCertEncoded };
    CMSG_SIGNED_ENCODE_INFO sei; memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei; sei.cSigners = 1; sei.rgSigners = signer_info; sei.cCertEncoded = 1; sei.rgCertEncoded = &cb;
    static BYTE msg[8192]; DWORD ml = sizeof msg;
    CHECK(CryptMsgEncodeAndSignCTL(ENC, &ci, &sei, 0, msg, &ml));
    HCERTSTORE st[STORES];
    for (int i = 0; i < STORES; i++) st[i] = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(CertAddEncodedCTLToStore(st[LIST], ENC, msg, ml, CERT_STORE_ADD_ALWAYS, NULL));
    for (DWORD i = 0; i + 20 <= ml; i++) if (memeq(msg + i, hash[LISTED], 20)) { memcpy(msg + i, hash[CHANGED], 20); break; }
    CHECK(CertAddEncodedCTLToStore(st[BAD_LIST], ENC, msg, ml, CERT_STORE_ADD_ALWAYS, NULL));
    SYSTEMTIME from = { 2024, 1, 1, 1 }, to = { 2024, 2, 4, 1 };
    SystemTimeToFileTime(&from, &ci.ThisUpdate); SystemTimeToFileTime(&to, &ci.NextUpdate);
    ml = sizeof msg;
    CHECK(CryptMsgEncodeAndSignCTL(ENC, &ci, &sei, 0, msg, &ml) && CertAddEncodedCTLToStore(st[EXPIRED], ENC, msg, ml, CERT_STORE_ADD_ALWAYS, NULL));
    CHECK(CertAddCertificateContextToStore(st[SIGNER], leaf, CERT_STORE_ADD_ALWAYS, NULL) && CertAddCertificateContextToStore(st[STRANGER], inter, CERT_STORE_ADD_ALWAYS, NULL));
    for (unsigned i = 0; i < sizeof row / sizeof *row; i++) {
        PCCTL_CONTEXT list = NULL; PCCERT_CONTEXT signer = NULL;
        CTL_USAGE u = { 1, &use[row[i].usage] };
        CTL_ANY_SUBJECT_INFO any = { { (LPSTR)szOID_OIWSEC_sha1, { 0, NULL } }, { 20, hash[row[i].subject] } };
        CTL_VERIFY_USAGE_PARA p = { sizeof p, { 0, NULL }, row[i].store != NONE, st + (row[i].store != NONE ? row[i].store : 0),
                                    row[i].signers != NONE, st + (row[i].signers != NONE ? row[i].signers : 0) };
        CTL_VERIFY_USAGE_STATUS s = { sizeof s, 0x1440, 0, &list, 0x1440, &signer, 0x1440 };
        void *subject = row[i].type == 1 ? (void *)&any : (void *)(row[i].subject == LISTED ? inter : leaf);
        SetLastError(0);
        BOOL ok = CertVerifyCTLUsage(ENC, row[i].type, subject, &u, row[i].flags, &p, &s);
        DWORD e = ok ? 0 : GetLastError();
        BOOL right = ok == !row[i].err && e == row[i].err && s.dwError == row[i].err && !s.dwFlags && !s.dwCtlEntryIndex && !s.dwSignerIndex &&
                     !list == !ok && !signer == !ok && (!signer || (signer->cbCertEncoded == leaf->cbCertEncoded && memeq(signer->pbCertEncoded, leaf->pbCertEncoded, leaf->cbCertEncoded)));
        if (!right) printf("  row %u: result=%d error=%08lX dwError=%08lX list=%d entry=%lX signer=%d signer_index=%lX, not error %08lX\n", i, ok, e, s.dwError, list != NULL, s.dwCtlEntryIndex, signer != NULL, s.dwSignerIndex, row[i].err);
        CHECK(right);
        if (list) CertFreeCTLContext(list);
        if (signer) CertFreeCertificateContext(signer);
    }
    for (int i = 0; i < STORES; i++) CertCloseStore(st[i], 0);
}
static void test_cmsg_controls(PCCERT_CONTEXT leaf, PCCERT_CONTEXT inter)
{
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh = 0; DWORD spec = 0; BOOL fr = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(leaf, 0, NULL, &kh, &spec, &fr));
    CMSG_SIGNER_ENCODE_INFO se[2]; memset(se, 0, sizeof se);
    for (int i = 0; i < 2; i++) { se[i].cbSize = i ? offsetof(CMSG_SIGNER_ENCODE_INFO, SignerId) : sizeof(CMSG_SIGNER_ENCODE_INFO);   /* with and without the CMS fields */ se[i].pCertInfo = leaf->pCertInfo; se[i].hCryptProv = kh; se[i].dwKeySpec = spec; }
    se[0].HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256; se[1].HashAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
    CMSG_SIGNED_ENCODE_INFO sei; memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei; sei.cSigners = 2; sei.rgSigners = se;
    static BYTE msg[16384], msg2[16384], buf[8192]; DWORD ml = sizeof msg, ml2, l;
    /* two signers */
    HCRYPTMSG h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"two", 3, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_ENCODED_SIGNER, 1, buf, &l));
    CHECKERR(CryptMsgGetParam(h, CMSG_ENCODED_SIGNER, 2, buf, &l), CRYPT_E_INVALID_INDEX);
    CHECKERR(CryptMsgGetParam(h, CMSG_COMPUTED_HASH_PARAM, 2, buf, &l), CRYPT_E_INVALID_INDEX);
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_COMPUTED_HASH_PARAM, 1, buf, &l) && l == 20);
    CryptMsgClose(h);
    h = dec(msg, ml, 0);
    CHECK(h && param_dword(h, CMSG_SIGNER_COUNT_PARAM) == 2);
    CMSG_CTRL_VERIFY_SIGNATURE_EX_PARA ve = { sizeof ve, 0, 1, CMSG_VERIFY_SIGNER_CERT, (void *)leaf };
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve));
    ve.dwSignerIndex = 0; CHECK(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve));
    /* the signers come sorted (DER SET OF, as on Windows): find the SHA-1 one */
    DWORD sha1_at = 2;
    for (DWORD i = 0; i < 2; i++) { l = sizeof buf; if (CryptMsgGetParam(h, CMSG_SIGNER_HASH_ALGORITHM_PARAM, i, buf, &l) && !strcmp(((CRYPT_ALGORITHM_IDENTIFIER *)buf)->pszObjId, szOID_OIWSEC_sha1)) sha1_at = i; }
    CHECK(sha1_at < 2);
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_COMPUTED_HASH_PARAM, sha1_at, buf, &l) && l == 20);
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_COMPUTED_HASH_PARAM, !sha1_at, buf, &l) && l == 32);
    CHECKERR(CryptMsgGetParam(h, CMSG_SIGNER_AUTH_ATTR_PARAM, 0, buf, &l), CRYPT_E_ATTRIBUTES_MISSING);
    /* certificates and CRLs in and out */
    CERT_BLOB cb = { inter->cbCertEncoded, inter->pbCertEncoded };
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_ADD_CERT, &cb) && param_dword(h, CMSG_CERT_COUNT_PARAM) == 1);
    CRL_BLOB crl = { sizeof fx_inter_crl, (BYTE *)fx_inter_crl };
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_ADD_CRL, &crl) && param_dword(h, CMSG_CRL_COUNT_PARAM) == 1);
    CERT_BLOB junk = { 3, (BYTE *)"\x04\x01x" };
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_ADD_CERT, &junk), CRYPT_E_ASN1_BADTAG);
    DWORD idx = 5;
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_DEL_CERT, &idx), CRYPT_E_INVALID_INDEX);
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_DEL_CRL, &idx), CRYPT_E_INVALID_INDEX);
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_DEL_SIGNER, &idx), CRYPT_E_INVALID_INDEX);
    /* an unauthenticated attribute, then the re-encoded message keeps all that and still verifies */
    BYTE attr[] = { 0x30, 0x0a, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x31, 0x03, 0x04, 0x01, 0x05 };   /* 1.2.3.4 = { OCTET STRING 05 } */
    CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR_PARA ua = { sizeof ua, 1, { sizeof attr, attr } };
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, &ua));
    l = sizeof buf; CHECKERR(CryptMsgGetParam(h, CMSG_SIGNER_UNAUTH_ATTR_PARAM, 1, buf, &l), CRYPT_E_ATTRIBUTES_MISSING);
    ua.dwSignerIndex = 2;
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, &ua), CRYPT_E_INVALID_INDEX);
    ua.dwSignerIndex = 1; ua.cbSize = 4;
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR, &ua), E_INVALIDARG);
    ml2 = sizeof msg2;
    CHECK(CryptMsgGetParam(h, CMSG_ENCODED_MESSAGE, 0, msg2, &ml2) && (ml2 != ml || memcmp(msg, msg2, ml)));
    HCRYPTMSG h2 = dec(msg2, ml2, 0);
    CHECK(h2 && param_dword(h2, CMSG_CERT_COUNT_PARAM) == 1 && param_dword(h2, CMSG_CRL_COUNT_PARAM) == 1 && param_dword(h2, CMSG_SIGNER_COUNT_PARAM) == 2);
    ve.dwSignerIndex = 1;
    CHECK(CryptMsgControl(h2, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve));   /* unauthenticated attributes are not signed */
    CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR_PARA du = { sizeof du, 1, 1 };
    CHECKERR(CryptMsgControl(h2, 0, CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR, &du), CRYPT_E_INVALID_INDEX);
    du.dwUnauthAttrIndex = 0;
    CHECK(CryptMsgControl(h2, 0, CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR, &du));
    CHECKERR(CryptMsgGetParam(h2, CMSG_SIGNER_UNAUTH_ATTR_PARAM, 1, buf, &l), CRYPT_E_ATTRIBUTES_MISSING);
    idx = 0;
    CHECK(CryptMsgControl(h2, 0, CMSG_CTRL_DEL_CERT, &idx) && param_dword(h2, CMSG_CERT_COUNT_PARAM) == 0);
    CHECK(CryptMsgControl(h2, 0, CMSG_CTRL_DEL_CRL, &idx) && param_dword(h2, CMSG_CRL_COUNT_PARAM) == 0);
    CHECK(CryptMsgControl(h2, 0, CMSG_CTRL_DEL_SIGNER, &idx) && param_dword(h2, CMSG_SIGNER_COUNT_PARAM) == 1);
    /* a new signer over the decoded content */
    CHECK(CryptMsgControl(h2, 0, CMSG_CTRL_ADD_SIGNER, &se[0]) && param_dword(h2, CMSG_SIGNER_COUNT_PARAM) == 2);
    ve.dwSignerIndex = 1;
    CHECK(CryptMsgControl(h2, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve));
    /* countersigning signer 0 (CryptMsgCountersign) and checking it (CryptMsgVerifyCountersignatureEncoded) */
    CHECK(CryptMsgCountersign(h2, 0, 1, &se[0]));
    CHECKERR(CryptMsgCountersign(h2, 5, 1, &se[0]), CRYPT_E_INVALID_INDEX);
    l = sizeof buf; CHECK(CryptMsgGetParam(h2, CMSG_SIGNER_UNAUTH_ATTR_PARAM, 0, buf, &l));
    CRYPT_ATTRIBUTES *cs = (CRYPT_ATTRIBUTES *)buf;
    CHECK(cs->cAttr == 1 && !strcmp(cs->rgAttr[0].pszObjId, szOID_RSA_counterSign) && cs->rgAttr[0].cValue == 1);
    static BYTE sig0[4096]; DWORD s0l = sizeof sig0;
    CHECK(CryptMsgGetParam(h2, CMSG_ENCODED_SIGNER, 0, sig0, &s0l));
    CHECK(CryptMsgVerifyCountersignatureEncoded(0, ENC, sig0, s0l, cs->rgAttr[0].rgValue[0].pbData, cs->rgAttr[0].rgValue[0].cbData, leaf->pCertInfo));
    CHECKERR(CryptMsgVerifyCountersignatureEncoded(0, ENC, sig0, s0l, cs->rgAttr[0].rgValue[0].pbData, cs->rgAttr[0].rgValue[0].cbData, inter->pCertInfo), CRYPT_E_SIGNER_NOT_FOUND);
    static BYTE ed[1024]; DWORD edl = sizeof ed; BYTE *edp = NULL;
    CHECK(CryptMsgGetParam(h2, CMSG_ENCRYPTED_DIGEST, 0, ed, &edl));
    for (DWORD i = 0; i + edl <= s0l; i++) if (memeq(sig0 + i, ed, edl)) { edp = sig0 + i; break; }
    CHECK(edp != NULL);
    if (edp) {
        edp[5] ^= 1;   /* the countersigned signature changed */
        CHECKERR(CryptMsgVerifyCountersignatureEncoded(0, ENC, sig0, s0l, cs->rgAttr[0].rgValue[0].pbData, cs->rgAttr[0].rgValue[0].cbData, leaf->pCertInfo), CRYPT_E_HASH_VALUE);
        edp[5] ^= 1;
    }
    static BYTE csig[4096]; DWORD csl = sizeof csig;
    CHECK(CryptMsgCountersignEncoded(ENC, sig0, s0l, 1, &se[1], csig, &csl));
    CHECK(CryptMsgVerifyCountersignatureEncodedEx(0, ENC, sig0, s0l, csig, csl, CMSG_VERIFY_SIGNER_CERT, (void *)leaf, 0, NULL));
    CHECKERR(CryptMsgVerifyCountersignatureEncodedEx(0, ENC, sig0, s0l, csig, csl, CMSG_VERIFY_SIGNER_CERT, (void *)inter, 0, NULL), NTE_BAD_SIGNATURE);
    CHECKERR(CryptMsgVerifyCountersignatureEncodedEx(0, ENC, sig0, s0l, csig, csl, 99, (void *)leaf, 0, NULL), E_INVALIDARG);
    CHECKERR(CryptMsgCountersignEncoded(ENC, sig0, s0l, 0, &se[1], csig, &csl), E_INVALIDARG);
    CryptMsgClose(h2);
    CryptMsgClose(h);
    /* a key identifier signer: CMS version 3, shown as a szOID_KEYID_RDN issuer in CMSG_SIGNER_CERT_INFO_PARAM */
    CMSG_SIGNER_ENCODE_INFO ks; memset(&ks, 0, sizeof ks);
    BYTE kid[] = { 9, 8, 7 };
    ks.cbSize = sizeof ks; ks.pCertInfo = leaf->pCertInfo; ks.hCryptProv = kh; ks.dwKeySpec = spec; ks.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    ks.SignerId.dwIdChoice = CERT_ID_KEY_IDENTIFIER; ks.SignerId.KeyId.cbData = 3; ks.SignerId.KeyId.pbData = kid;
    sei.cSigners = 1; sei.rgSigners = &ks;
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
    ml = sizeof msg;
    CHECK(h && param_dword(h, CMSG_VERSION_PARAM) == 3 && CryptMsgUpdate(h, (const BYTE *)"k", 1, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    CryptMsgClose(h);
    h = dec(msg, ml, 0);
    CHECK(h && param_dword(h, CMSG_VERSION_PARAM) == 3);
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_SIGNER_CERT_INFO_PARAM, 0, buf, &l) && ((CERT_INFO *)buf)->SerialNumber.cbData == 1 && ((CERT_INFO *)buf)->SerialNumber.pbData[0] == 0);
    char name[128]; CertNameToStrA(X509_ASN_ENCODING, &((CERT_INFO *)buf)->Issuer, CERT_OID_NAME_STR, name, sizeof name);
    CHECK(!strncmp(name, "1.3.6.1.4.1.311.10.7.1=", 23));
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_SIGNER_CERT_ID_PARAM, 0, buf, &l) && ((CERT_ID *)buf)->dwIdChoice == CERT_ID_KEY_IDENTIFIER && ((CERT_ID *)buf)->KeyId.cbData == 3);
    ve.dwSignerIndex = 0;
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve));
    CryptMsgClose(h);
    /* a signed CTL (CryptMsgSignCTL): the inner content type is szOID_CTL and CertCreateCTLContext takes it */
    CTL_USAGE use = { 0, NULL };
    CTL_INFO ci; memset(&ci, 0, sizeof ci);
    ci.dwVersion = CTL_V1; ci.SubjectUsage = use; ci.SubjectAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
    GetSystemTimeAsFileTime(&ci.ThisUpdate);
    se[0].cbSize = sizeof(CMSG_SIGNER_ENCODE_INFO); sei.rgSigners = se; sei.cSigners = 1;
    ml = sizeof msg;
    CHECK(CryptMsgEncodeAndSignCTL(ENC, &ci, &sei, 0, msg, &ml));
    PCCTL_CONTEXT ctl = CertCreateCTLContext(ENC, msg, ml);
    CHECK(ctl != NULL);
    if (ctl) CertFreeCTLContext(ctl);
    test_ctl_usage(leaf, inter, &se[0]);
    CHECKERR(CryptMsgEncodeAndSignCTL(ENC, &ci, &sei, 0x100, msg, &ml), E_INVALIDARG);
    /* bug: the flag check took 0x8 for CMSG_CMS_ENCAPSULATED_CTL_FLAG (0x8000), which was refused and
     * never reached the encoding; there is no flag 0x8 */
    CHECKERR(CryptMsgEncodeAndSignCTL(ENC, &ci, &sei, 0x8, msg, &ml), E_INVALIDARG);
    CHECKERR(CryptMsgEncodeAndSignCTL(ENC, &ci, &sei, CMSG_ENCODE_SORTED_CTL_FLAG, msg, &ml), E_INVALIDARG);   /* sorted CTLs: not supported */
    ml = sizeof msg;
    CHECK(CryptMsgEncodeAndSignCTL(ENC, &ci, &sei, CMSG_CMS_ENCAPSULATED_CTL_FLAG, msg, &ml));
    h = dec(msg, ml, 0);
    l = sizeof buf; CHECK(h && CryptMsgGetParam(h, CMSG_INNER_CONTENT_TYPE_PARAM, 0, buf, &l) && !strcmp((char *)buf, szOID_CTL));
    CHECK(h && param_dword(h, CMSG_VERSION_PARAM) == CMSG_SIGNED_DATA_V3);   /* CMS-encapsulated */
    if (h) CryptMsgClose(h);
    {   /* the CTL sits in an OCTET STRING right after the inner content type */
        static const BYTE ctl_oid[] = { 0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x01 };
        BOOL octets = FALSE;
        for (DWORD i = 0; i + sizeof ctl_oid + 6 < ml; i++)
            if (!memcmp(msg + i, ctl_oid, sizeof ctl_oid)) { const BYTE *p = msg + i + sizeof ctl_oid; DWORD hl0; der_len(p, &hl0); octets = p[0] == 0xA0 && p[hl0] == 0x04; break; }
        CHECK(octets);
    }
    /* the encode side of CMSG_SIGNER_ENCODE_INFO checks */
    se[0].pCertInfo = NULL;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL), E_INVALIDARG);
    se[0].pCertInfo = leaf->pCertInfo; se[0].cbSize = 12;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL), E_INVALIDARG);
    se[0].cbSize = sizeof(CMSG_SIGNER_ENCODE_INFO); se[0].hCryptProv = (HCRYPTPROV)&ci;   /* not a provider or key handle */
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL), ERROR_INVALID_PARAMETER);
    se[0].hCryptProv = kh;
    /* a failed final update leaves the message as it was opened: a later one can succeed */
    static const BYTE bogus_oid[] = { 0x30, 0x0f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x07, 0xa0, 0x02, 0x04, 0x00 };
    static const BYTE data_msg[] = { 0x30, 0x10, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x03, 0x04, 0x01, 0x41 };
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    CHECKERR(CryptMsgUpdate(h, bogus_oid, sizeof bogus_oid, TRUE), CRYPT_E_INVALID_MSG_TYPE);
    CHECK(param_dword(h, CMSG_TYPE_PARAM) == 0);
    CHECK(CryptMsgUpdate(h, data_msg, sizeof data_msg, TRUE) && param_dword(h, CMSG_TYPE_PARAM) == CMSG_DATA);
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 1 && buf[0] == 'A');
    CryptMsgClose(h);
    static const BYTE bad_signed[] = { 0x30, 0x0f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0, 0x02, 0x04, 0x00 };
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    CHECKERR(CryptMsgUpdate(h, bad_signed, sizeof bad_signed, TRUE), CRYPT_E_ASN1_BADTAG);   /* signed, but no SignedData in it */
    /* Win11 keeps the type the failed update read; the next message is still a whole ContentInfo (bug: it was taken
     * as bare signed content) */
    CHECK(param_dword(h, CMSG_TYPE_PARAM) == CMSG_SIGNED);
    CHECK(CryptMsgUpdate(h, data_msg, sizeof data_msg, TRUE) && param_dword(h, CMSG_TYPE_PARAM) == CMSG_DATA);
    CryptMsgClose(h);
    h = CryptMsgOpenToDecode(ENC, 0, CMSG_SIGNED, 0, NULL, NULL);
    CHECKERR(CryptMsgUpdate(h, data_msg + 15, 3, TRUE), CRYPT_E_ASN1_BADTAG);
    CHECK(param_dword(h, CMSG_TYPE_PARAM) == CMSG_SIGNED);
    CryptMsgClose(h);
    /* hostile input: nesting beyond reason, lengths near 2^32 (bug guards: quadratic walking, 32-bit size wrap) */
    static BYTE nest[2 + 11 + 2 + 200];
    memcpy(nest, "\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01\xa0\x80", 15);
    for (int i = 15; i + 1 < (int)sizeof nest; i += 2) { nest[i] = 0x24; nest[i + 1] = 0x80; }
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!CryptMsgUpdate(h, nest, sizeof nest, TRUE) && (GetLastError() == CRYPT_E_ASN1_CORRUPT || GetLastError() == CRYPT_E_ASN1_EOD));
    CryptMsgClose(h);
    static const BYTE huge[] = { 0x30, 0x84, 0xff, 0xff, 0xff, 0xfe, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
                                 0xa0, 0x84, 0xff, 0xff, 0xff, 0xf0, 0x30, 0x84, 0xff, 0xff, 0xff, 0xe0, 0x02, 0x84, 0xff, 0xff, 0xff, 0xff };
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!CryptMsgUpdate(h, huge, sizeof huge, TRUE) && (GetLastError() == CRYPT_E_ASN1_CORRUPT || GetLastError() == CRYPT_E_ASN1_EOD));
    CryptMsgClose(h);
    /* CMSG_CRYPT_RELEASE_CONTEXT_FLAG with two signers on one provider: released once (bug guard: twice) */
    HCRYPTPROV rp = 0; HCRYPTKEY rk = 0;
    CHECK(CryptAcquireContextW(&rp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) && CryptGenKey(rp, AT_SIGNATURE, 1024 << 16, &rk));
    CryptDestroyKey(rk);
    CHECK(CryptContextAddRef(rp, NULL, 0));   /* our own reference besides the message's */
    CMSG_SIGNER_ENCODE_INFO two[2]; memset(two, 0, sizeof two);
    for (int i = 0; i < 2; i++) { two[i].cbSize = sizeof two[i]; two[i].pCertInfo = leaf->pCertInfo; two[i].hCryptProv = rp; two[i].dwKeySpec = AT_SIGNATURE; two[i].HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256; }
    CMSG_SIGNED_ENCODE_INFO tsi; memset(&tsi, 0, sizeof tsi); tsi.cbSize = sizeof tsi; tsi.cSigners = 2; tsi.rgSigners = two;
    h = CryptMsgOpenToEncode(ENC, CMSG_CRYPT_RELEASE_CONTEXT_FLAG, CMSG_SIGNED, &tsi, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"r", 1, TRUE));
    CryptMsgClose(h);
    BYTE pb[64]; DWORD pbl = sizeof pb;
    CHECK(CryptGetProvParam(rp, PP_NAME, pb, &pbl, 0));   /* still alive: one reference left */
    CHECK(CryptReleaseContext(rp, 0));
    /* CryptMsgClose: NULL succeeds; CryptMsgDuplicate keeps the message alive */
    CHECK(CryptMsgClose(NULL));
    CHECK(CryptMsgDuplicate(NULL) == NULL);
    CHECKERR(CryptMsgUpdate(NULL, data_msg, 1, TRUE), E_INVALIDARG);
    CHECKERR(CryptMsgControl(NULL, 0, CMSG_CTRL_VERIFY_HASH, NULL), E_INVALIDARG);
    if (fr) CryptReleaseContext(kh, 0);
}


/* the simplified functions: CryptHashMessage, CryptVerify(Detached)MessageHash, CryptEncryptMessage,
 * CryptDecryptMessage, CryptSignAndEncryptMessage, CryptDecryptAndVerifyMessageSignature */
static void test_simple_messages(PCCERT_CONTEXT leaf, PCCERT_CONTEXT inter)
{
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    static BYTE msg[8192], buf[8192]; DWORD ml, l, hl;
    BYTE hash[32], want[32]; DWORD wl = sizeof want;
    const BYTE *two[2] = { (const BYTE *)"hel", (const BYTE *)"lo" }; DWORD two_l[2] = { 3, 2 };
    const BYTE *one[1] = { (const BYTE *)"hello" }; DWORD one_l[1] = { 5 };
    CHECK(CryptHashCertificate(0, CALG_SHA_256, 0, (const BYTE *)"hello", 5, want, &wl));
    CRYPT_HASH_MESSAGE_PARA hp = { sizeof hp, ENC, 0, { (LPSTR)szOID_NIST_sha256, { 0, NULL } }, NULL };
    /* CryptHashMessage */
    ml = sizeof msg; hl = sizeof hash;
    CHECK(CryptHashMessage(&hp, FALSE, 1, one, one_l, msg, &ml, hash, &hl) && hl == 32 && memeq(hash, want, 32));
    l = 0; CHECK(CryptHashMessage(&hp, FALSE, 1, one, one_l, NULL, &l, NULL, NULL) && l == ml);   /* the size alone */
    DWORD small = 3;
    CHECKERR(CryptHashMessage(&hp, FALSE, 1, one, one_l, msg + 4000, &small, NULL, NULL), ERROR_MORE_DATA);
    CHECK(small == ml);
    CHECK(CryptHashMessage(&hp, FALSE, 0, NULL, NULL, NULL, NULL, NULL, NULL));   /* Windows: no output wanted, nothing done */
    hp.dwMsgEncodingType = X509_ASN_ENCODING;
    l = 7; CHECK(CryptHashMessage(&hp, FALSE, 1, one, one_l, NULL, &l, NULL, NULL) && l == 7);   /* a foreign encoding type "succeeds" untouched */
    hp.dwMsgEncodingType = ENC; hp.cbSize = 4;
    CHECKERR(CryptHashMessage(&hp, FALSE, 1, one, one_l, NULL, &l, NULL, NULL), E_INVALIDARG);
    hp.cbSize = sizeof hp; hp.HashAlgorithm.pszObjId = (LPSTR)"1.2.3";
    CHECKERR(CryptHashMessage(&hp, FALSE, 1, one, one_l, msg + 4000, &l, NULL, NULL), CRYPT_E_UNKNOWN_ALGO);
    hp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    l = sizeof buf; CHECKERR(CryptHashMessage(&hp, FALSE, 2, two, two_l, buf, &l, NULL, NULL), CRYPT_E_MSG_ERROR);   /* several pieces need fDetachedHash */
    /* CryptVerifyMessageHash */
    l = sizeof buf; hl = sizeof hash; memset(hash, 0, sizeof hash);
    CHECK(CryptVerifyMessageHash(&hp, msg, ml, buf, &l, hash, &hl) && l == 5 && memeq(buf, "hello", 5) && hl == 32 && memeq(hash, want, 32));
    BYTE bad[512]; memcpy(bad, msg, ml);
    for (DWORD i = 0; i + 5 <= ml; i++) if (memeq(bad + i, "hello", 5)) { bad[i] = 'y'; break; }
    CHECKERR(CryptVerifyMessageHash(&hp, bad, ml, NULL, NULL, NULL, NULL), CRYPT_E_HASH_VALUE);
    CHECKERR(CryptVerifyMessageHash(&hp, NULL, 0, NULL, NULL, NULL, NULL), CRYPT_E_ASN1_EOD);
    hp.dwMsgEncodingType = X509_ASN_ENCODING;
    CHECKERR(CryptVerifyMessageHash(&hp, msg, ml, NULL, NULL, NULL, NULL), E_INVALIDARG);
    hp.dwMsgEncodingType = ENC;
    /* detached: CryptHashMessage + CryptVerifyDetachedMessageHash over the pieces */
    ml = sizeof msg;
    CHECK(CryptHashMessage(&hp, TRUE, 2, two, two_l, msg, &ml, NULL, NULL));
    hl = sizeof hash;
    CHECK(CryptVerifyDetachedMessageHash(&hp, msg, ml, 2, two, two_l, hash, &hl) && hl == 32 && memeq(hash, want, 32));
    CHECK(CryptVerifyDetachedMessageHash(&hp, msg, ml, 1, one, one_l, NULL, NULL));
    CHECKERR(CryptVerifyDetachedMessageHash(&hp, msg, ml, 1, two, two_l, NULL, NULL), CRYPT_E_HASH_VALUE);
    CHECK(CryptVerifyDetachedMessageHash(&hp, msg, ml, 0, NULL, NULL, NULL, NULL));   /* Windows: nothing to check */
    CHECKERR(CryptVerifyDetachedMessageHash(&hp, msg, ml, 0, NULL, NULL, NULL, &hl), CRYPT_E_HASH_VALUE);   /* ... unless the hash is asked for */
    CHECK(CryptVerifyMessageHash(&hp, msg, ml, NULL, NULL, NULL, NULL));   /* Windows: a detached hash "verifies" */
    CHECKERR(CryptVerifyDetachedMessageHash(&hp, msg, ml, 1, NULL, NULL, NULL, NULL), E_INVALIDARG);
    /* CryptEncryptMessage / CryptDecryptMessage */
    PCCERT_CONTEXT rcpt[2] = { inter, leaf };
    CRYPT_ENCRYPT_MESSAGE_PARA ep; memset(&ep, 0, sizeof ep);
    ep.cbSize = sizeof ep; ep.dwMsgEncodingType = ENC; ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;
    ml = sizeof msg;
    CHECK(CryptEncryptMessage(&ep, 2, rcpt, (const BYTE *)"top secret", 10, msg, &ml));
    HCERTSTORE keys = leaf->hCertStore;
    CRYPT_DECRYPT_MESSAGE_PARA dp = { sizeof dp, ENC, 1, &keys };
    PCCERT_CONTEXT xchg = NULL;
    l = sizeof buf;
    CHECK(CryptDecryptMessage(&dp, msg, ml, buf, &l, &xchg) && l == 10 && memeq(buf, "top secret", 10) && xchg && CertCompareCertificate(X509_ASN_ENCODING, xchg->pCertInfo, leaf->pCertInfo));
    CertFreeCertificateContext(xchg);
    l = 0; CHECK(CryptDecryptMessage(&dp, msg, ml, NULL, &l, NULL) && l == 10);
    l = 3; xchg = (PCCERT_CONTEXT)1;
    CHECKERR(CryptDecryptMessage(&dp, msg, ml, buf, &l, &xchg), ERROR_MORE_DATA);
    CHECK(l == 10 && xchg == NULL);
    HCERTSTORE empty = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CRYPT_DECRYPT_MESSAGE_PARA dp0 = { sizeof dp0, ENC, 1, &empty };
    l = sizeof buf;
    CHECKERR(CryptDecryptMessage(&dp0, msg, ml, buf, &l, NULL), CRYPT_E_NO_DECRYPT_CERT);
    CertAddCertificateContextToStore(empty, inter, CERT_STORE_ADD_ALWAYS, NULL);   /* a recipient, but no private key */
    CHECKERR(CryptDecryptMessage(&dp0, msg, ml, buf, &l, NULL), CRYPT_E_NO_DECRYPT_CERT);
    CertCloseStore(empty, 0);
    CHECKERR(CryptDecryptMessage(&dp, one[0], 5, buf, &l, NULL), CRYPT_E_ASN1_BADTAG);
    ml = sizeof msg;   /* not an enveloped message */
    CHECK(CryptHashMessage(&hp, FALSE, 1, one, one_l, msg + 4096, &ml, NULL, NULL));
    CHECKERR(CryptDecryptMessage(&dp, msg + 4096, ml, buf, &l, NULL), CRYPT_E_UNEXPECTED_MSG_TYPE);
    dp.cbSize = 4;
    CHECKERR(CryptDecryptMessage(&dp, msg, ml, buf, &l, NULL), E_INVALIDARG);
    dp.cbSize = sizeof dp; dp.rghCertStore = NULL;
    CHECKERR(CryptDecryptMessage(&dp, msg, ml, buf, &l, NULL), E_INVALIDARG);
    dp.rghCertStore = &keys;
    ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)"1.2.3";
    l = 99; CHECKERR(CryptEncryptMessage(&ep, 2, rcpt, (const BYTE *)"x", 1, msg, &l), CRYPT_E_UNKNOWN_ALGO);
    CHECK(l == 0);
    ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC; ep.dwMsgEncodingType = X509_ASN_ENCODING;
    l = 99; CHECKERR(CryptEncryptMessage(&ep, 2, rcpt, (const BYTE *)"x", 1, msg, &l), E_INVALIDARG);
    CHECK(l == 0);
    ep.dwMsgEncodingType = ENC;
    l = 99; CHECKERR(CryptEncryptMessage(&ep, 2, NULL, (const BYTE *)"x", 1, msg, &l), E_INVALIDARG);
    /* CryptSignAndEncryptMessage / CryptDecryptAndVerifyMessageSignature */
    CRYPT_SIGN_MESSAGE_PARA sp; memset(&sp, 0, sizeof sp);
    sp.cbSize = sizeof sp; sp.dwMsgEncodingType = ENC; sp.pSigningCert = leaf; sp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    sp.cMsgCert = 1; sp.rgpMsgCert = &leaf;
    ml = sizeof msg;
    CHECK(CryptSignAndEncryptMessage(&sp, &ep, 1, &rcpt[1], (const BYTE *)"signed+sealed", 13, msg, &ml));
    CRYPT_VERIFY_MESSAGE_PARA vp = { sizeof vp, ENC };
    PCCERT_CONTEXT signer = NULL; xchg = NULL;
    l = sizeof buf;
    CHECK(CryptDecryptAndVerifyMessageSignature(&dp, &vp, 0, msg, ml, buf, &l, &xchg, &signer) && l == 13 && memeq(buf, "signed+sealed", 13) && signer && xchg);
    if (signer) CertFreeCertificateContext(signer);
    if (xchg) CertFreeCertificateContext(xchg);
    HCRYPTMSG h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);   /* the inner content type says signed */
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE));
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_INNER_CONTENT_TYPE_PARAM, 0, buf, &l) && !strcmp((char *)buf, szOID_RSA_signedData));
    CryptMsgClose(h);
    signer = (PCCERT_CONTEXT)1; xchg = (PCCERT_CONTEXT)1;
    CHECKERR(CryptDecryptAndVerifyMessageSignature(&dp, &vp, 1, msg, ml, buf, &l, &xchg, &signer), CRYPT_E_NO_SIGNER);
    CHECK(signer == NULL && xchg == NULL);
    vp.cbSize = 4;
    CHECKERR(CryptDecryptAndVerifyMessageSignature(&dp, &vp, 0, msg, ml, buf, &l, NULL, NULL), E_INVALIDARG);
    vp.cbSize = sizeof vp;
    CHECKERR(CryptSignAndEncryptMessage(NULL, &ep, 1, &rcpt[1], (const BYTE *)"x", 1, msg, &ml), E_INVALIDARG);
    CMSG_ENVELOPED_ENCODE_INFO ei; memset(&ei, 0, sizeof ei);
    ei.cbSize = sizeof ei; ei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, (LPSTR)"not.an.oid", NULL), CRYPT_E_OID_FORMAT);   /* bug: wrote a broken OID */
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, (LPSTR)"not.an.oid", NULL);   /* data messages ignore it (as Windows) */
    CHECK(h != NULL);
    CryptMsgClose(h);
    BYTE av[] = { 0x05, 0x00 }; CRYPT_ATTR_BLOB ab = { 2, av }; CRYPT_ATTRIBUTE at = { (LPSTR)"one.two", 1, &ab };
    sp.cAuthAttr = 1; sp.rgAuthAttr = &at; ml = sizeof msg;
    CHECKERR(CryptSignMessage(&sp, FALSE, 1, one, one_l, msg, &ml), E_INVALIDARG);   /* bug: an attribute OID that is no OID was written as 06 00 */
    sp.cAuthAttr = 0; sp.rgAuthAttr = NULL;
    /* a signer certificate whose public key names no algorithm: Windows reports it not found */
    CRYPT_VERIFY_MESSAGE_PARA vp2 = { sizeof vp2, ENC };
    CERT_INFO ci; memset(&ci, 0, sizeof ci);
    ci.Issuer = leaf->pCertInfo->Issuer; ci.SerialNumber = leaf->pCertInfo->SerialNumber; ci.SubjectPublicKeyInfo.Algorithm.pszObjId = (LPSTR)"";
    ml = sizeof msg;
    CHECK(CryptSignMessage(&sp, FALSE, 1, one, one_l, msg, &ml));
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE));
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, &ci), CRYPT_E_NOT_FOUND);
    ci.SubjectPublicKeyInfo.Algorithm.pszObjId = NULL;   /* no OID at all: an RSA key, here an empty one */
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, &ci), CRYPT_E_ASN1_EOD);
    CryptMsgClose(h);
    (void)vp2;
}

/* PKCS #1 v1.5 SHA-256 signature (big-endian) with a CSP or NCrypt key */
static DWORD sign_sha256(HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh, DWORD spec, const BYTE *data, DWORD n, BYTE *sig, DWORD max)
{
    BYTE hash[32]; DWORD hl = sizeof hash, sl = max;
    if (!CryptHashCertificate(0, CALG_SHA_256, 0, data, n, hash, &hl)) return 0;
    if (spec == CERT_NCRYPT_KEY_SPEC) {
        BCRYPT_PKCS1_PADDING_INFO pad = { BCRYPT_SHA256_ALGORITHM };
        return NCryptSignHash(kh, &pad, hash, 32, sig, max, &sl, BCRYPT_PAD_PKCS1) == 0 ? sl : 0;
    }
    HCRYPTHASH hh = 0; BOOL ok;
    HCRYPTPROV a = aes_twin(kh);
    ok = a && CryptCreateHash(a, CALG_SHA_256, 0, 0, &hh) && CryptSetHashParam(hh, HP_HASHVAL, hash, 0) && CryptSignHashW(hh, spec, NULL, 0, sig, &sl);
    if (hh) CryptDestroyHash(hh);
    if (a) CryptReleaseContext(a, 0);
    if (!ok) return 0;
    for (DWORD i = 0; i < sl / 2; i++) { BYTE t = sig[i]; sig[i] = sig[sl - 1 - i]; sig[sl - 1 - i] = t; }   /* CSP signatures are little-endian */
    return sl;
}
/* regressions found by review and by fuzzing the CryptMsg decoder */
static void test_cmsg_decode_regressions(PCCERT_CONTEXT leaf)
{
    const DWORD ENC = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    BYTE buf[512]; DWORD l;
    /* bug: a DigestedData message with a hash OID OpenSSL does not know (1.2.3) hashed its content with a
     * NULL digest context and crashed. The update succeeds; the hash is unavailable. */
    static const BYTE dd_unknown[] = { 0x30,0x2C,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x05,0xA0,0x1F,0x30,0x1D,0x02,0x01,0x00,
        0x30,0x04,0x06,0x02,0x2A,0x03,0x30,0x10,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x01,0xA0,0x03,0x04,0x01,0x41,0x04,0x00 };
    static const BYTE dd_unknown_det[] = { 0x30,0x27,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x05,0xA0,0x1A,0x30,0x18,0x02,0x01,0x00,
        0x30,0x04,0x06,0x02,0x2A,0x03,0x30,0x0B,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x01,0x04,0x00 };
    HCRYPTMSG h = dec(dd_unknown, sizeof dd_unknown, 0);
    CHECK(h && param_dword(h, CMSG_TYPE_PARAM) == CMSG_HASHED);
    l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 1 && buf[0] == 'A');
    l = sizeof buf; CHECKERR(CryptMsgGetParam(h, CMSG_COMPUTED_HASH_PARAM, 0, buf, &l), NTE_BAD_ALGID);
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_HASH, NULL), NTE_BAD_ALGID);
    CryptMsgClose(h);
    /* the same, streamed byte by byte */
    struct acc *a = (struct acc *)calloc(1, sizeof *a);
    CMSG_STREAM_INFO so = { 0, acc_out, a };
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &so);
    BOOL ok = h != NULL;
    for (DWORD i = 0; ok && i < sizeof dd_unknown; i++) ok = CryptMsgUpdate(h, dd_unknown + i, 1, i + 1 == sizeof dd_unknown);
    CHECK(ok && a->n == 1 && a->buf[0] == 'A' && a->finals == 1);
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_HASH, NULL), NTE_BAD_ALGID);
    CryptMsgClose(h);
    free(a);
    /* detached: the content comes after the message, whole and in pieces */
    h = dec(dd_unknown_det, sizeof dd_unknown_det, CMSG_DETACHED_FLAG);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"he", 2, FALSE) && CryptMsgUpdate(h, (const BYTE *)"llo", 3, TRUE));
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_HASH, NULL), NTE_BAD_ALGID);
    CryptMsgClose(h);
    a = (struct acc *)calloc(1, sizeof *a); so.pvArg = a;
    h = CryptMsgOpenToDecode(ENC, CMSG_DETACHED_FLAG, 0, 0, NULL, &so);
    CHECK(h && CryptMsgUpdate(h, dd_unknown_det, 10, FALSE) && CryptMsgUpdate(h, dd_unknown_det + 10, sizeof dd_unknown_det - 10, TRUE) &&
          CryptMsgUpdate(h, (const BYTE *)"hello", 5, TRUE));
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_HASH, NULL), NTE_BAD_ALGID);
    CryptMsgClose(h);
    free(a);

    /* bug (fuzzer): messages missing elements their SEQUENCE requires were accepted: a signedData
     * ContentInfo without content, a SignedData without encapContentInfo (whole and streamed) */
    static const BYTE ci_no_content[] = { 0x30,0x80,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x02,0x00,0x00 };
    static const BYTE sd_no_encap[] = { 0x30,0x80,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x02,0xA0,0x80,0x30,0x80,0x02,0x01,0x01,
        0x31,0x0B,0x30,0x09,0x06,0x05,0x2B,0x0E,0x03,0x02,0x1A,0x05,0x00,0x00,0x00,0x00,0x00,0x00,0x00 };
    static const BYTE dd_no_digest[] = { 0x30,0x23,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x05,0xA0,0x16,0x30,0x14,0x02,0x01,0x00,
        0x30,0x04,0x06,0x02,0x2A,0x03,0x30,0x09,0x06,0x07,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01 };
    static const BYTE ed_no_eci[] = { 0x30,0x12,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x03,0xA0,0x05,0x30,0x03,0x02,0x01,0x00 };
    CHECKERR(dec(ci_no_content, sizeof ci_no_content, 0), CRYPT_E_ASN1_EOD);
    CHECKERR(dec(sd_no_encap, sizeof sd_no_encap, 0), CRYPT_E_ASN1_EOD);
    CHECKERR(dec(dd_no_digest, sizeof dd_no_digest, 0), CRYPT_E_ASN1_EOD);
    CHECKERR(dec(ed_no_eci, sizeof ed_no_eci, 0), CRYPT_E_ASN1_EOD);
    a = (struct acc *)calloc(1, sizeof *a); so.pvArg = a;
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &so);
    ok = h != NULL;
    DWORD at = 0;
    for (; ok && at < sizeof sd_no_encap; at++) ok = CryptMsgUpdate(h, sd_no_encap + at, 1, at + 1 == sizeof sd_no_encap);
    CHECK(!ok && GetLastError() == CRYPT_E_ASN1_EOD && at == 35);   /* when the SignedData ends */
    CHECK(a->finals == 0);
    CryptMsgClose(h);
    free(a);

    /* bug: signatures were checked over the authenticated attributes re-encoded as DER (sorted), not over
     * the bytes that were signed: a valid signer whose attributes are not in DER SET OF order failed with
     * NTE_BAD_SIGNATURE. Here the encoder's (sorted) attributes are reversed in place and signed again. */
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh = 0; DWORD spec = 0; BOOL fr = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(leaf, 0, NULL, &kh, &spec, &fr));
    BYTE custom[] = { 0x04, 0x03, 'z', 'z', 'z' };
    CRYPT_ATTR_BLOB cv = { sizeof custom, custom };
    CRYPT_ATTRIBUTE ca = { (LPSTR)"1.2.3.4.5", 1, &cv };
    CMSG_SIGNER_ENCODE_INFO se; memset(&se, 0, sizeof se);
    se.cbSize = sizeof se; se.pCertInfo = leaf->pCertInfo; se.hCryptProv = kh; se.dwKeySpec = spec; se.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    se.cAuthAttr = 1; se.rgAuthAttr = &ca;
    CMSG_SIGNED_ENCODE_INFO sei; memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei; sei.cSigners = 1; sei.rgSigners = &se;
    static BYTE msg[8192], attrs[1024], sig[1024], es[4096]; DWORD ml = sizeof msg;
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"abc", 3, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    CryptMsgClose(h);
    /* find the signer's [0]: three SEQUENCEs filling it exactly, one of them the content type */
    static const BYTE ct_oid[] = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03 };
    DWORD hl, al = 0; at = 0;
    for (DWORD i = 0; i + 16 < ml && !at; i++) {
        if (msg[i] != 0xA0) continue;
        DWORD ih, il = der_len(msg + i, &ih), n = 0, q = i + ih, eh;
        if (il > 200 || i + ih + il > ml) continue;
        while (q < i + ih + il && msg[q] == 0x30 && n < 4) { q += der_len(msg + q, &eh) + eh; n++; }
        BOOL has_ct = FALSE;
        for (DWORD k = i + ih; k + sizeof ct_oid <= i + ih + il; k++) if (!memcmp(msg + k, ct_oid, sizeof ct_oid)) has_ct = TRUE;
        if (q == i + ih + il && n == 3 && has_ct) at = i;
    }
    CHECK(at != 0);
    if (at) {
        al = der_len(msg + at, &hl);
        /* the attributes in reverse order: three of them (content type, message digest, 1.2.3.4.5) */
        DWORD off[8], len[8], cnt = 0;
        for (DWORD p = at + hl; p < at + hl + al && cnt < 8; cnt++) { DWORD eh; off[cnt] = p; len[cnt] = der_len(msg + p, &eh); len[cnt] += eh; p += len[cnt]; }
        CHECK(cnt == 3);
        DWORD w = 0;
        for (DWORD k = cnt; k-- > 0;) { memcpy(attrs + w, msg + off[k], len[k]); w += len[k]; }
        memcpy(msg + at + hl, attrs, w);
        /* signed as SET OF (tag 0x31), the same length bytes */
        memcpy(attrs, msg + at, hl + al); attrs[0] = 0x31;
        DWORD sl = sign_sha256(kh, spec, attrs, hl + al, sig, sizeof sig);
        CHECK(sl == 256);
        /* the signature: after [0], the signature AlgorithmIdentifier, then OCTET STRING */
        DWORD p = at + hl + al, eh;
        p += der_len(msg + p, &eh) + eh;
        DWORD ol = der_len(msg + p, &eh);
        CHECK(msg[p] == 0x04 && ol == sl);
        if (ol == sl) memcpy(msg + p + eh, sig, sl);
        h = dec(msg, ml, 0);
        CHECK(h != NULL);
        CHECK(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo));
        /* the decoded signer keeps the attributes as they came */
        l = sizeof es; CHECK(CryptMsgGetParam(h, CMSG_ENCODED_SIGNER, 0, es, &l));
        BOOL found = FALSE;
        for (DWORD i = 0; i + hl + al <= l; i++) if (!memcmp(es + i, msg + at, hl + al)) found = TRUE;
        CHECK(found);
        CryptMsgClose(h);
        /* a changed attribute still fails */
        msg[at + hl + al - 1] ^= 1;
        h = dec(msg, ml, 0);
        CHECKERR(h && CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo), NTE_BAD_SIGNATURE);
        if (h) CryptMsgClose(h);
    }

    /* bug: RSA-OAEP key transport ignored the algorithm's parameters (always SHA-1, MGF1-SHA-1, no
     * label) while writing them into the message: a recipient decrypting as the parameters say failed.
     * Here SHA-256, MGF1-SHA-256 and the label "L"; the key is decrypted independently with NCrypt. */
    static BYTE oaep256[] = { 0x30,0x41,
        0xA0,0x0F,0x30,0x0D,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,
        0xA1,0x1C,0x30,0x1A,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x08,0x30,0x0D,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,
        0xA2,0x10,0x30,0x0E,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x09,0x04,0x01,'L' };
    /* and the defaults (no parameters from the caller): written as 30 00, decrypted with SHA-1 */
    CMSG_KEY_TRANS_RECIPIENT_ENCODE_INFO kt; memset(&kt, 0, sizeof kt);
    kt.cbSize = sizeof kt; kt.RecipientPublicKey = leaf->pCertInfo->SubjectPublicKeyInfo.PublicKey;
    kt.KeyEncryptionAlgorithm.pszObjId = (LPSTR)szOID_RSAES_OAEP;
    kt.RecipientId.dwIdChoice = CERT_ID_ISSUER_SERIAL_NUMBER;
    kt.RecipientId.IssuerSerialNumber.Issuer = leaf->pCertInfo->Issuer; kt.RecipientId.IssuerSerialNumber.SerialNumber = leaf->pCertInfo->SerialNumber;
    CMSG_RECIPIENT_ENCODE_INFO re = { CMSG_KEY_TRANS_RECIPIENT, { &kt } };
    CMSG_ENVELOPED_ENCODE_INFO ei; memset(&ei, 0, sizeof ei);
    ei.cbSize = sizeof ei; ei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC; ei.cRecipients = 1; ei.rgCmsRecipients = &re;
    CRYPT_DATA_BLOB pfx = { sizeof fx_leaf_pfx, (BYTE *)fx_leaf_pfx };
    HCERTSTORE cs = PFXImportCertStore(&pfx, L"titania", PKCS12_ALWAYS_CNG_KSP);
    PCCERT_CONTEXT cl = cs ? CertFindCertificateInStore(cs, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, NULL, NULL) : NULL;
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE nk = 0; DWORD nspec = 0; BOOL nfr = FALSE;
    CHECK(cl && CryptAcquireCertificatePrivateKey(cl, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG, NULL, &nk, &nspec, &nfr) && nspec == CERT_NCRYPT_KEY_SPEC);
    for (int v = 0; v < 2; v++) {
        kt.KeyEncryptionAlgorithm.Parameters.cbData = v ? 0 : sizeof oaep256; kt.KeyEncryptionAlgorithm.Parameters.pbData = v ? NULL : oaep256;
        h = CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL);
        ml = sizeof msg;
        CHECK(h && CryptMsgUpdate(h, (const BYTE *)"oaep", 4, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
        CryptMsgClose(h);
        h = dec(msg, ml, 0);
        l = sizeof es; CHECK(h && CryptMsgGetParam(h, CMSG_CMS_RECIPIENT_INFO_PARAM, 0, es, &l));
        if (!h) continue;
        CMSG_KEY_TRANS_RECIPIENT_INFO *ktr = ((CMSG_CMS_RECIPIENT_INFO *)es)->pKeyTrans;
        if (!v) CHECK(ktr->KeyEncryptionAlgorithm.Parameters.cbData == sizeof oaep256 && memeq(ktr->KeyEncryptionAlgorithm.Parameters.pbData, oaep256, sizeof oaep256));
        else CHECK(ktr->KeyEncryptionAlgorithm.Parameters.cbData == 2 && memeq(ktr->KeyEncryptionAlgorithm.Parameters.pbData, "\x30\x00", 2));
        BCRYPT_OAEP_PADDING_INFO op = { v ? BCRYPT_SHA1_ALGORITHM : BCRYPT_SHA256_ALGORITHM, v ? NULL : (PUCHAR)"L", v ? 0 : 1 };
        BYTE ck[64]; DWORD cl2 = 0;
        CHECK(nk && NCryptDecrypt(nk, ktr->EncryptedKey.pbData, ktr->EncryptedKey.cbData, &op, ck, sizeof ck, &cl2, NCRYPT_PAD_OAEP_FLAG) == 0 && cl2 == 16);
        CMSG_CTRL_KEY_TRANS_DECRYPT_PARA kd = { sizeof kd, kh, spec, ktr, 0 };
        CHECK(CryptMsgControl(h, 0, CMSG_CTRL_KEY_TRANS_DECRYPT, &kd));
        l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 4 && memeq(buf, "oaep", 4));
        CryptMsgClose(h);
    }
    /* NULL parameters (05 00, as older encoders write them) are the defaults too */
    {
        h = CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL);
        ml = sizeof msg;
        CHECK(h && CryptMsgUpdate(h, (const BYTE *)"oaep", 4, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
        CryptMsgClose(h);
        static const BYTE oaep_oid[] = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x07, 0x30, 0x00 };
        for (DWORD i = 0; i + sizeof oaep_oid <= ml; i++) if (memeq(msg + i, oaep_oid, sizeof oaep_oid)) { msg[i + 11] = 0x05; break; }
        h = dec(msg, ml, 0);
        CMSG_CTRL_DECRYPT_PARA dp0 = { sizeof dp0, kh, spec, 0 };
        CHECK(h && CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp0));
        l = sizeof buf; CHECK(h && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 4 && memeq(buf, "oaep", 4));
        if (h) CryptMsgClose(h);
    }
    if (nfr) NCryptFreeObject(nk);
    CertFreeCertificateContext(cl);
    if (cs) CertCloseStore(cs, 0);
    /* parameters naming a hash that does not exist, and malformed ones */
    BYTE oaep_bad[] = { 0x30,0x08,0xA0,0x06,0x30,0x04,0x06,0x02,0x2A,0x03 };
    kt.KeyEncryptionAlgorithm.Parameters.cbData = sizeof oaep_bad; kt.KeyEncryptionAlgorithm.Parameters.pbData = oaep_bad;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL), NTE_BAD_ALGID);
    oaep_bad[2] = 0xA3;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL), CRYPT_E_ASN1_BADTAG);
    /* bug: enveloped CMS fields were copied unchecked (NULL data crashed; values need not be DER) */
    kt.KeyEncryptionAlgorithm.Parameters.cbData = 0;
    CERT_BLOB nullcert = { 10, NULL };
    ei.cCertEncoded = 1; ei.rgCertEncoded = &nullcert;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL), CRYPT_E_ASN1_BADTAG);
    ei.cCertEncoded = 0;
    BYTE notder[] = { 0x04, 0x05, 0x01 };
    CRYPT_ATTR_BLOB nb = { sizeof notder, notder };
    CRYPT_ATTRIBUTE na = { (LPSTR)"1.2.3", 1, &nb };
    ei.cUnprotectedAttr = 1; ei.rgUnprotectedAttr = &na;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL), E_INVALIDARG);
    ei.cUnprotectedAttr = 0;
    kt.RecipientId.IssuerSerialNumber.Issuer.cbData = 0;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL), E_INVALIDARG);
    kt.RecipientId.dwIdChoice = CERT_ID_KEY_IDENTIFIER;
    CHECKERR(CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &ei, NULL, NULL), E_INVALIDARG);   /* an empty key identifier */

    /* bug: an enveloped message with a recipient that is not key transport (key agreement [1], KEK [2],
     * password [3]) failed to decode with CRYPT_E_ASN1_BADTAG, even when it also had the user's RSA
     * recipient. Built from an envelope for leaf: recipients kari, ktri (leaf), kekri, pwri. */
    {
        static BYTE env[4096], out[4096], t1[1024], t2[1024], rset[2048];
        DWORD el = sizeof env;
        CERT_INFO *rec1[1] = { leaf->pCertInfo };
        CMSG_ENVELOPED_ENCODE_INFO e1; memset(&e1, 0, sizeof e1);
        e1.cbSize = sizeof e1; e1.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC; e1.cRecipients = 1; e1.rgpRecipients = rec1;
        h = CryptMsgOpenToEncode(ENC, 0, CMSG_ENVELOPED, &e1, NULL, NULL);
        CHECK(h && CryptMsgUpdate(h, (const BYTE *)"mixed", 5, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, env, &el));
        CryptMsgClose(h);
        /* ContentInfo { OID, [0] { EnvelopedData { version, SET recipients, ECI } } } */
        DWORD hl0, hl1, hl2, hlv, hls;
        der_len(env, &hl0); DWORD p = hl0;
        DWORD oidl = der_len(env + p, &hl1) + hl1; DWORD oid_at = p; p += oidl;
        der_len(env + p, &hl1); p += hl1;   /* [0] */
        der_len(env + p, &hl2); p += hl2;   /* EnvelopedData */
        DWORD vl = der_len(env + p, &hlv) + hlv; p += vl;
        DWORD sl = der_len(env + p, &hls); DWORD ktri_at = p + hls, ktri_l = sl; p += hls + sl;
        DWORD rest_at = p, rest_l = el - p;   /* ECI (definite lengths: everything to the end) */
        /* kari: version 3, originator public key, ukm "uk", alg, one key for rKeyId 01 02 */
        BYTE *q = t1; DWORD n;
        static const BYTE kari_body_a[] = { 0x02, 0x01, 0x03,
            0xA0, 0x11, 0xA1, 0x0F, 0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x03, 0x02, 0x00, 0x04,
            0xA1, 0x04, 0x04, 0x02, 'u', 'k',
            0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x04,
            0x30, 0x0D, 0x30, 0x0B, 0xA0, 0x04, 0x04, 0x02, 0x01, 0x02, 0x04, 0x03, 'k', 'k', 'k' };
        n = der_tlv(q, 0xA1, kari_body_a, sizeof kari_body_a); q += n;
        memcpy(q, env + ktri_at, ktri_l); q += ktri_l;
        static const BYTE kekri_body[] = { 0x02, 0x01, 0x04,
            0x30, 0x15, 0x04, 0x02, 'k', 'i', 0x18, 0x0F, '2', '0', '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
            0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x05, 0x04, 0x02, 'e', 'k' };
        q += der_tlv(q, 0xA2, kekri_body, sizeof kekri_body);
        static const BYTE pwri_body[] = { 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x06, 0x04, 0x01, 0x00 };
        q += der_tlv(q, 0xA3, pwri_body, sizeof pwri_body);
        DWORD rl = der_tlv(rset, 0x31, t1, (DWORD)(q - t1));
        /* EnvelopedData version 2 (RFC 5652: other recipient types), recipients, the rest */
        q = t2; *q++ = 0x02; *q++ = 0x01; *q++ = 0x02;
        memcpy(q, rset, rl); q += rl; memcpy(q, env + rest_at, rest_l); q += rest_l;
        DWORD edl = der_tlv(t1, 0x30, t2, (DWORD)(q - t2));
        DWORD xl = der_tlv(t2, 0xA0, t1, edl);
        memcpy(t1, env + oid_at, oidl); memcpy(t1 + oidl, t2, xl);
        DWORD ml2 = der_tlv(out, 0x30, t1, oidl + xl);
        h = dec(out, ml2, 0);
        CHECK(h != NULL);
        if (h) {
            CHECK(param_dword(h, CMSG_CMS_RECIPIENT_COUNT_PARAM) == 4);
            CHECK(param_dword(h, CMSG_RECIPIENT_COUNT_PARAM) == 1);   /* key transport only */
            l = sizeof es; CHECK(CryptMsgGetParam(h, CMSG_CMS_RECIPIENT_INFO_PARAM, 0, es, &l));
            CMSG_CMS_RECIPIENT_INFO *ri = (CMSG_CMS_RECIPIENT_INFO *)es;
            CHECK(ri->dwRecipientChoice == CMSG_KEY_AGREE_RECIPIENT);
            if (ri->dwRecipientChoice == CMSG_KEY_AGREE_RECIPIENT) {
                CMSG_KEY_AGREE_RECIPIENT_INFO *ka = ri->pKeyAgree;
                CHECK(ka->dwVersion == 3 && ka->dwOriginatorChoice == CMSG_KEY_AGREE_ORIGINATOR_PUBLIC_KEY &&
                      !strcmp(ka->OriginatorPublicKeyInfo.Algorithm.pszObjId, szOID_ECC_PUBLIC_KEY) &&
                      ka->OriginatorPublicKeyInfo.PublicKey.cbData == 1 && ka->OriginatorPublicKeyInfo.PublicKey.pbData[0] == 0x04);
                CHECK(ka->UserKeyingMaterial.cbData == 2 && memeq(ka->UserKeyingMaterial.pbData, "uk", 2) && !strcmp(ka->KeyEncryptionAlgorithm.pszObjId, "1.2.3.4"));
                CHECK(ka->cRecipientEncryptedKeys == 1 && ka->rgpRecipientEncryptedKeys[0]->RecipientId.dwIdChoice == CERT_ID_KEY_IDENTIFIER &&
                      ka->rgpRecipientEncryptedKeys[0]->RecipientId.KeyId.cbData == 2 && ka->rgpRecipientEncryptedKeys[0]->EncryptedKey.cbData == 3);
            }
            l = sizeof es; CHECK(CryptMsgGetParam(h, CMSG_CMS_RECIPIENT_INFO_PARAM, 2, es, &l) && ri->dwRecipientChoice == CMSG_MAIL_LIST_RECIPIENT);
            if (ri->dwRecipientChoice == CMSG_MAIL_LIST_RECIPIENT) {
                CMSG_MAIL_LIST_RECIPIENT_INFO *mli = ri->pMailList;
                SYSTEMTIME st; FileTimeToSystemTime(&mli->Date, &st);
                CHECK(mli->dwVersion == 4 && mli->KeyId.cbData == 2 && memeq(mli->KeyId.pbData, "ki", 2) && st.wYear == 2025 &&
                      mli->EncryptedKey.cbData == 2 && !strcmp(mli->KeyEncryptionAlgorithm.pszObjId, "1.2.3.5"));
            }
            l = sizeof es; CHECK(CryptMsgGetParam(h, CMSG_CMS_RECIPIENT_INFO_PARAM, 1, es, &l) && ri->dwRecipientChoice == CMSG_KEY_TRANS_RECIPIENT);
            l = sizeof es; CHECKERR(CryptMsgGetParam(h, CMSG_CMS_RECIPIENT_INFO_PARAM, 3, es, &l), CRYPT_E_UNKNOWN_ALGO);   /* password: no structure */
            l = sizeof es; CHECK(CryptMsgGetParam(h, CMSG_RECIPIENT_INFO_PARAM, 0, es, &l) && CertCompareCertificateName(X509_ASN_ENCODING, &((CERT_INFO *)es)->Issuer, &leaf->pCertInfo->Issuer));
            l = sizeof es; CHECKERR(CryptMsgGetParam(h, CMSG_RECIPIENT_INFO_PARAM, 1, es, &l), CRYPT_E_INVALID_INDEX);
            CMSG_CTRL_DECRYPT_PARA dp1 = { sizeof dp1, kh, spec, 1 };
            CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp1), CRYPT_E_INVALID_INDEX);   /* key transport index */
            dp1.dwRecipientIndex = 0;
            CHECK(CryptMsgControl(h, 0, CMSG_CTRL_DECRYPT, &dp1));
            l = sizeof buf; CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 5 && memeq(buf, "mixed", 5));
            CHECK(param_dword(h, CMSG_RECIPIENT_INDEX_PARAM) == 0 && param_dword(h, CMSG_CMS_RECIPIENT_INDEX_PARAM) == 1);
            CryptMsgClose(h);
        }
        /* and the one-call API finds the user's recipient */
        HCERTSTORE st1 = leaf->hCertStore;
        CRYPT_DECRYPT_MESSAGE_PARA dmp = { sizeof dmp, ENC, 1, &st1 };
        l = sizeof buf; CHECK(CryptDecryptMessage(&dmp, out, ml2, buf, &l, NULL) && l == 5 && memeq(buf, "mixed", 5));
        /* streamed, byte by byte */
        a = (struct acc *)calloc(1, sizeof *a); so.pvArg = a;
        h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &so);
        ok = h != NULL;
        for (DWORD i = 0; ok && i < ml2; i++) ok = CryptMsgUpdate(h, out + i, 1, i + 1 == ml2);
        CHECK(ok && param_dword(h, CMSG_CMS_RECIPIENT_COUNT_PARAM) == 4);
        if (h) CryptMsgClose(h);
        free(a);
    }

    /* bug: CryptSignMessage signed afresh for the size query and for the real call; DER ECDSA
     * signatures vary in length, so the real call was often longer than the size it had given and
     * failed with ERROR_MORE_DATA (CryptSignAndEncryptMessage, which does both, failed outright). The
     * size query is an upper bound now and the real call sets the actual size. */
    {
        NCRYPT_PROV_HANDLE np = 0; NCRYPT_KEY_HANDLE ek = 0;
        CHECK(NCryptOpenStorageProvider(&np, MS_KEY_STORAGE_PROVIDER, 0) == 0);
        NCRYPT_KEY_HANDLE old = 0;
        if (NCryptOpenKey(np, &old, L"titania-cmsg-ecdsa", 0, 0) == 0) NCryptDeleteKey(old, 0);
        CHECK(NCryptCreatePersistedKey(np, &ek, NCRYPT_ECDSA_P256_ALGORITHM, L"titania-cmsg-ecdsa", 0, 0) == 0 && NCryptFinalizeKey(ek, 0) == 0);
        if (ek) NCryptFreeObject(ek);
        BYTE nb[64]; DWORD nl = sizeof nb;
        CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Titania ECDSA", CERT_X500_NAME_STR, NULL, nb, &nl, NULL));
        CERT_NAME_BLOB subj = { nl, nb };
        CRYPT_KEY_PROV_INFO kpi = { (LPWSTR)L"titania-cmsg-ecdsa", (LPWSTR)MS_KEY_STORAGE_PROVIDER, 0, 0, 0, NULL, 0 };
        PCCERT_CONTEXT ec = CertCreateSelfSignCertificate(0, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
        CHECK(ec && !strcmp(ec->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId, szOID_ECC_PUBLIC_KEY));
        if (ec) {
            CRYPT_SIGN_MESSAGE_PARA esp; memset(&esp, 0, sizeof esp);
            esp.cbSize = sizeof esp; esp.dwMsgEncodingType = ENC; esp.pSigningCert = ec; esp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
            esp.cMsgCert = 1; esp.rgpMsgCert = &ec;
            const BYTE *it[1] = { (const BYTE *)"ecd" }; DWORD isz[1] = { 3 };
            CRYPT_VERIFY_MESSAGE_PARA evp = { sizeof evp, ENC };
            int bad = 0, varied = 0; DWORD first = 0;
            for (int i = 0; i < 64; i++) {
                DWORD q = 0;
                if (!CryptSignMessage(&esp, FALSE, 1, it, isz, NULL, &q)) { bad++; continue; }
                BYTE *mb = malloc(q); DWORD got = q;
                if (!CryptSignMessage(&esp, FALSE, 1, it, isz, mb, &got) || got > q) bad++;
                else {
                    if (!first) first = got; else if (got != first) varied = 1;
                    BYTE dec2[16]; DWORD dl2 = sizeof dec2;
                    if (!CryptVerifyMessageSignature(&evp, 0, mb, got, dec2, &dl2, NULL) || dl2 != 3 || !memeq(dec2, "ecd", 3)) bad++;
                }
                free(mb);
            }
            CHECK(bad == 0);
            CHECK(varied);   /* the real sizes do vary (DER ECDSA), the query covered each */
            /* CryptSignAndEncryptMessage: the signed message inside an envelope for leaf */
            CRYPT_ENCRYPT_MESSAGE_PARA eep; memset(&eep, 0, sizeof eep);
            eep.cbSize = sizeof eep; eep.dwMsgEncodingType = ENC; eep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;
            int bad2 = 0;
            for (int i = 0; i < 32; i++) {
                DWORD q = 0;
                if (!CryptSignAndEncryptMessage(&esp, &eep, 1, &leaf, (const BYTE *)"ecd", 3, NULL, &q)) { bad2++; continue; }
                BYTE *mb = malloc(q); DWORD got = q;
                if (!CryptSignAndEncryptMessage(&esp, &eep, 1, &leaf, (const BYTE *)"ecd", 3, mb, &got) || got > q) bad2++;
                free(mb);
            }
            CHECK(bad2 == 0);
            CertFreeCertificateContext(ec);
        }
        if (NCryptOpenKey(np, &old, L"titania-cmsg-ecdsa", 0, 0) == 0) NCryptDeleteKey(old, 0);
        if (np) NCryptFreeObject(np);
    }

    /* two signers with one certificate, the second one's signature broken */
    {
        CMSG_SIGNER_ENCODE_INFO s2[2]; memset(s2, 0, sizeof s2);
        for (int i = 0; i < 2; i++) { s2[i].cbSize = sizeof s2[i]; s2[i].pCertInfo = leaf->pCertInfo; s2[i].hCryptProv = kh; s2[i].dwKeySpec = spec; }
        s2[0].HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256; s2[1].HashAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
        BYTE uv1[] = { 0x04, 0x01, 0x01 }, uv2[] = { 0x04, 0x01, 0x02 };
        CRYPT_ATTR_BLOB ub1 = { 3, uv1 }, ub2 = { 3, uv2 };
        CRYPT_ATTRIBUTE ua[2] = { { (LPSTR)"1.2.3.4", 1, &ub1 }, { (LPSTR)"1.2.3.5", 1, &ub2 } };
        s2[0].cUnauthAttr = 2; s2[0].rgUnauthAttr = ua;
        CERT_BLOB cb = { leaf->cbCertEncoded, leaf->pbCertEncoded };
        CMSG_SIGNED_ENCODE_INFO se2; memset(&se2, 0, sizeof se2);
        se2.cbSize = sizeof se2; se2.cSigners = 2; se2.rgSigners = s2; se2.cCertEncoded = 1; se2.rgCertEncoded = &cb;
        static BYTE m2[8192]; DWORD m2l = sizeof m2;
        h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &se2, NULL, NULL);
        CHECK(h && CryptMsgUpdate(h, (const BYTE *)"two", 3, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, m2, &m2l));
        CryptMsgClose(h);
        /* bug: unauthenticated attributes of a decoded signer came back sorted, not as received.
         * Swap the two (each 12 bytes, sorted 1.2.3.4 first) in place. */
        static const BYTE a4[] = { 0x30, 0x0A, 0x06, 0x03, 0x2A, 0x03, 0x04 };
        for (DWORD i = 0; i + 24 <= m2l; i++)
            if (memeq(m2 + i, a4, sizeof a4)) { BYTE t[12]; memcpy(t, m2 + i, 12); memmove(m2 + i, m2 + i + 12, 12); memcpy(m2 + i + 12, t, 12); break; }
        h = dec(m2, m2l, 0);
        DWORD idx = 0xffffffff;
        for (DWORD i = 0; h && i < 2; i++) { l = sizeof es; if (CryptMsgGetParam(h, CMSG_SIGNER_UNAUTH_ATTR_PARAM, i, es, &l)) idx = i; }
        CHECK(idx != 0xffffffff);
        if (idx != 0xffffffff) {
            l = sizeof es; CHECK(CryptMsgGetParam(h, CMSG_SIGNER_UNAUTH_ATTR_PARAM, idx, es, &l) && ((CRYPT_ATTRIBUTES *)es)->cAttr == 2 &&
                                 !strcmp(((CRYPT_ATTRIBUTES *)es)->rgAttr[0].pszObjId, "1.2.3.5"));   /* as received */
            l = sizeof es; CHECK(CryptMsgGetParam(h, CMSG_ENCODED_SIGNER, idx, es, &l));
            static const BYTE a5[] = { 0x30, 0x0A, 0x06, 0x03, 0x2A, 0x03, 0x05 };
            DWORD at5 = 0, at4 = 0;
            for (DWORD i = 0; i + 7 <= l; i++) { if (memeq(es + i, a5, 7)) at5 = i; if (memeq(es + i, a4, 7)) at4 = i; }
            CHECK(at5 && at4 && at5 < at4);
        }
        /* bug: CryptVerifyMessageSignature verified the first signer of the certificate, not the one asked for */
        DWORD other = idx == 0 ? 1 : 0;   /* the signer without attributes */
        l = sizeof es; CHECK(h && CryptMsgGetParam(h, CMSG_ENCRYPTED_DIGEST, other, es, &l) && l > 16);
        if (h) CryptMsgClose(h);
        for (DWORD i = 0; i + l <= m2l; i++) if (memeq(m2 + i, es, l)) { m2[i + l / 2] ^= 0x55; break; }
        CRYPT_VERIFY_MESSAGE_PARA vp3 = { sizeof vp3, ENC };
        BYTE d3[16]; DWORD d3l = sizeof d3;
        CHECKERR(CryptVerifyMessageSignature(&vp3, other, m2, m2l, d3, &d3l, NULL), NTE_BAD_SIGNATURE);
        d3l = sizeof d3; CHECK(CryptVerifyMessageSignature(&vp3, idx, m2, m2l, d3, &d3l, NULL) && d3l == 3);
        /* bug: CryptVerifyMessageHash took a signed message without content for a hashed one */
        CRYPT_HASH_MESSAGE_PARA hp = { sizeof hp, ENC, 0, { (LPSTR)szOID_NIST_sha256, { 0, NULL } }, NULL };
        static BYTE m3[8192]; DWORD m3l = sizeof m3;
        se2.cSigners = 1;
        h = CryptMsgOpenToEncode(ENC, CMSG_DETACHED_FLAG, CMSG_SIGNED, &se2, NULL, NULL);
        CHECK(h && CryptMsgUpdate(h, (const BYTE *)"two", 3, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, m3, &m3l));
        if (h) CryptMsgClose(h);
        CHECKERR(CryptVerifyMessageHash(&hp, m3, m3l, NULL, NULL, NULL, NULL), CRYPT_E_INVALID_MSG_TYPE);
        /* bug: CMSG_CTRL_ADD_CERT stored trailing bytes after the certificate */
        h = dec(m2, m2l, 0);
        static BYTE cx[4096]; memcpy(cx, leaf->pbCertEncoded, leaf->cbCertEncoded); memcpy(cx + leaf->cbCertEncoded, "junk", 4);
        CERT_BLOB cxb = { leaf->cbCertEncoded + 4, cx };
        CHECK(h && CryptMsgControl(h, 0, CMSG_CTRL_ADD_CERT, &cxb) && param_dword(h, CMSG_CERT_COUNT_PARAM) == 2);
        l = sizeof es; CHECK(h && CryptMsgGetParam(h, CMSG_CERT_PARAM, 1, es, &l) && l == leaf->cbCertEncoded);
        if (h) CryptMsgClose(h);
    }
    if (fr) { if (spec == CERT_NCRYPT_KEY_SPEC) NCryptFreeObject(kh); else CryptReleaseContext(kh, 0); }
}
static void test_messages(void)
{
    CRYPT_DATA_BLOB pfx = { sizeof fx_leaf_pfx, (BYTE *)fx_leaf_pfx };
    HCERTSTORE s = PFXImportCertStore(&pfx, L"titania", 0);
    PCCERT_CONTEXT leaf = s ? CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, NULL, NULL) : NULL;
    PCCERT_CONTEXT inter = mk(fx_inter_der, sizeof fx_inter_der);
    CHECK(leaf != NULL);
    if (!leaf) return;
    /* CryptSignMessage / CryptVerifyMessageSignature */
    CRYPT_SIGN_MESSAGE_PARA sp; memset(&sp, 0, sizeof sp);
    sp.cbSize = sizeof sp; sp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING; sp.pSigningCert = leaf;
    sp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256; sp.cMsgCert = 1; sp.rgpMsgCert = &leaf;
    const BYTE *items[1] = { (const BYTE *)"hello" }; DWORD sizes[1] = { 5 };
    BYTE msg[8192]; DWORD ml = 0;
    CHECK(CryptSignMessage(&sp, FALSE, 1, items, sizes, NULL, &ml) && ml > 5);
    ml = sizeof msg;
    CHECK(CryptSignMessage(&sp, FALSE, 1, items, sizes, msg, &ml));
    CRYPT_VERIFY_MESSAGE_PARA vp = { sizeof vp, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING };
    BYTE out[64]; DWORD ol = sizeof out; PCCERT_CONTEXT signer = NULL;
    CHECK(CryptVerifyMessageSignature(&vp, 0, msg, ml, out, &ol, &signer) && ol == 5 && !memcmp(out, "hello", 5) && signer && CertCompareCertificate(X509_ASN_ENCODING, signer->pCertInfo, leaf->pCertInfo));
    CertFreeCertificateContext(signer);
    ol = 2;
    CHECKERR(CryptVerifyMessageSignature(&vp, 0, msg, ml, out, &ol, NULL), ERROR_MORE_DATA);
    CHECK(ol == 5);
    CHECKERR(CryptVerifyMessageSignature(&vp, 1, msg, ml, out, &ol, NULL), CRYPT_E_NO_SIGNER);
    BYTE bad[8192]; memcpy(bad, msg, ml);
    for (DWORD i = 0; i + 5 <= ml; i++) if (!memcmp(bad + i, "hello", 5)) { bad[i] = 'j'; break; }   /* change the content */
    ol = sizeof out;
    /* without authenticated attributes the signature covers the content itself (as on Windows) */
    CHECKERR(CryptVerifyMessageSignature(&vp, 0, bad, ml, out, &ol, NULL), NTE_BAD_SIGNATURE);
    vp.cbSize = 4;
    CHECKERR(CryptVerifyMessageSignature(&vp, 0, msg, ml, out, &ol, NULL), E_INVALIDARG);
    /* H8: Win8+ CRYPT_VERIFY_MESSAGE_PARA V2 (trailing pStrongSignPara) accepted alongside V1 */
    {
        struct {
            DWORD cbSize, dwMsgAndCertEncodingType;
            HCRYPTPROV_LEGACY hCryptProv;
            PFN_CRYPT_GET_SIGNER_CERTIFICATE pfnGetSignerCertificate;
            void *pvGetArg;
            const void *pStrongSignPara;
        } vp2;
        DWORD v1_sz = (DWORD)offsetof(__typeof__(vp2), pStrongSignPara);
        DWORD v2_sz = (DWORD)sizeof(vp2);
        memset(&vp2, 0, sizeof vp2);
        vp2.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        vp2.cbSize = v1_sz;
        ol = sizeof out;
        CHECK(CryptVerifyMessageSignature((CRYPT_VERIFY_MESSAGE_PARA *)&vp2, 0, msg, ml, out, &ol, NULL) && ol == 5 && !memcmp(out, "hello", 5));
        vp2.cbSize = v2_sz;
        ol = sizeof out;
        CHECK(CryptVerifyMessageSignature((CRYPT_VERIFY_MESSAGE_PARA *)&vp2, 0, msg, ml, out, &ol, NULL) && ol == 5 && !memcmp(out, "hello", 5));
        vp2.cbSize = v1_sz + 1;
        ol = sizeof out;
        CHECKERR(CryptVerifyMessageSignature((CRYPT_VERIFY_MESSAGE_PARA *)&vp2, 0, msg, ml, out, &ol, NULL), E_INVALIDARG);
        vp2.cbSize = v2_sz + 4;
        ol = sizeof out;
        CHECKERR(CryptVerifyMessageSignature((CRYPT_VERIFY_MESSAGE_PARA *)&vp2, 0, msg, ml, out, &ol, NULL), E_INVALIDARG);
        /* detached signature with V2 cbSize too */
        BYTE dmsg[8192]; DWORD dml = sizeof dmsg;
        CHECK(CryptSignMessage(&sp, TRUE, 1, items, sizes, dmsg, &dml));
        vp2.cbSize = v2_sz;
        CHECK(CryptVerifyDetachedMessageSignature((CRYPT_VERIFY_MESSAGE_PARA *)&vp2, 0, dmsg, dml, 1, items, sizes, NULL));
        vp2.cbSize = v1_sz - 1;
        CHECKERR(CryptVerifyDetachedMessageSignature((CRYPT_VERIFY_MESSAGE_PARA *)&vp2, 0, dmsg, dml, 1, items, sizes, NULL), E_INVALIDARG);
    }
    vp.cbSize = sizeof vp;
    CHECKERR(CryptSignMessage(NULL, FALSE, 1, items, sizes, msg, &ml), E_INVALIDARG);
    HCERTSTORE ms = CryptGetMessageCertificates(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, msg, ml);
    CHECK(ms && count_certs(ms) == 1);
    CertCloseStore(ms, 0);
    /* decoding: parameters and CryptMsgControl */
    HCRYPTMSG h = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
    DWORD v = 0, vl = sizeof v;
    CHECK(CryptMsgGetParam(h, CMSG_TYPE_PARAM, 0, &v, &vl) && v == 0);   /* bug: crashed before the data came; the type is always there */
    CHECK(CryptMsgUpdate(h, msg, ml, TRUE));
    CHECKERR(CryptMsgUpdate(h, msg, ml, TRUE), CRYPT_E_MSG_ERROR);
    vl = sizeof v; CHECK(CryptMsgGetParam(h, CMSG_TYPE_PARAM, 0, &v, &vl) && v == CMSG_SIGNED);
    vl = sizeof v; CHECK(CryptMsgGetParam(h, CMSG_CERT_COUNT_PARAM, 0, &v, &vl) && v == 1);
    vl = sizeof v; CHECK(CryptMsgGetParam(h, CMSG_CRL_COUNT_PARAM, 0, &v, &vl) && v == 0);
    vl = sizeof v; CHECK(CryptMsgGetParam(h, CMSG_VERSION_PARAM, 0, &v, &vl) && v == 1);
    BYTE cb[64]; DWORD cl = sizeof cb;
    CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, cb, &cl) && cl == 5 && !memcmp(cb, "hello", 5));
    DWORD sil = 0;
    CHECK(CryptMsgGetParam(h, CMSG_CMS_SIGNER_INFO_PARAM, 0, NULL, &sil) && sil > sizeof(CMSG_CMS_SIGNER_INFO));
    CMSG_CMS_SIGNER_INFO *csi = malloc(sil);
    CHECK(CryptMsgGetParam(h, CMSG_CMS_SIGNER_INFO_PARAM, 0, csi, &sil) && csi->SignerId.dwIdChoice == CERT_ID_ISSUER_SERIAL_NUMBER && !strcmp(csi->HashAlgorithm.pszObjId, szOID_NIST_sha256));
    free(csi);
    CHECKERR(CryptMsgGetParam(h, CMSG_CERT_PARAM, 5, cb, &cl), CRYPT_E_INVALID_INDEX);
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, leaf->pCertInfo));
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE, inter->pCertInfo), CRYPT_E_SIGNER_NOT_FOUND);
    CMSG_CTRL_VERIFY_SIGNATURE_EX_PARA ve = { sizeof ve, 0, 0, CMSG_VERIFY_SIGNER_CERT, (void *)inter };
    CHECKERR(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve), NTE_BAD_SIGNATURE);
    ve.pvSigner = (void *)leaf;
    CHECK(CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &ve));
    CHECKERR(CryptMsgControl(h, 0, 77, NULL), CRYPT_E_CONTROL_TYPE);
    CryptMsgClose(h);
    /* encoding: data, then signed */
    h = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL);
    CHECK(h != NULL);
    cl = sizeof cb;
    CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, cb, &cl) && cl == 17 && cb[15] == 0x04 && cb[16] == 0);   /* before the update: empty content */
    CHECK(CryptMsgUpdate(h, (const BYTE *)"abc", 3, TRUE));
    cl = sizeof cb;
    CHECK(CryptMsgGetParam(h, CMSG_BARE_CONTENT_PARAM, 0, cb, &cl) && cl == 5 && !memcmp(cb, "\x04\x03" "abc", 5));
    cl = sizeof cb;
    CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, cb, &cl) && cb[0] == 0x30);
    CryptMsgClose(h);
    HCRYPTMSG d = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
    BYTE cb2[16]; DWORD cl2 = sizeof cb2;
    CHECK(CryptMsgUpdate(d, cb, cl, TRUE) && CryptMsgGetParam(d, CMSG_CONTENT_PARAM, 0, cb2, &cl2) && cl2 == 3 && !memcmp(cb2, "abc", 3));
    vl = sizeof v; CHECK(CryptMsgGetParam(d, CMSG_TYPE_PARAM, 0, &v, &vl) && v == CMSG_DATA);
    CryptMsgClose(d);
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh = 0; DWORD spec = 0; BOOL fr = FALSE;
    CHECK(CryptAcquireCertificatePrivateKey(leaf, 0, NULL, &kh, &spec, &fr));
    CMSG_SIGNER_ENCODE_INFO se; memset(&se, 0, sizeof se);
    se.cbSize = sizeof se; se.pCertInfo = leaf->pCertInfo; se.hCryptProv = kh; se.dwKeySpec = spec; se.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    CERT_BLOB cert = { leaf->cbCertEncoded, leaf->pbCertEncoded };
    CMSG_SIGNED_ENCODE_INFO sei; memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei; sei.cSigners = 1; sei.rgSigners = &se; sei.cCertEncoded = 1; sei.rgCertEncoded = &cert;
    h = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_SIGNED, &sei, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"signed!", 7, TRUE));
    ml = sizeof msg;
    CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml));
    CryptMsgClose(h);
    ol = sizeof out;
    CHECK(CryptVerifyMessageSignature(&vp, 0, msg, ml, out, &ol, NULL) && ol == 7 && !memcmp(out, "signed!", 7));
    if (fr) CryptReleaseContext(kh, 0);
    CHECKERR(CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 9, NULL, NULL, NULL), CRYPT_E_INVALID_MSG_TYPE);
    CHECKERR(CryptMsgOpenToEncode(X509_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL), E_INVALIDARG);
    test_messages_more(leaf, inter);
    test_cmsg_hashed();
    test_cmsg_enveloped(leaf);
    test_cmsg_streaming(leaf);
    test_cmsg_controls(leaf, inter);
    test_simple_messages(leaf, inter);
    test_cmsg_decode_regressions(leaf);
    CertFreeCertificateContext(inter); CertFreeCertificateContext(leaf);
    CertCloseStore(s, 0);
}

static int my_encoder_calls;
static BOOL WINAPI my_encoder(DWORD enc, LPCSTR type, const void *info, DWORD flags, PCRYPT_ENCODE_PARA para, void *out, DWORD *len)
{
    (void)enc; (void)type; (void)info; (void)flags; (void)para;
    my_encoder_calls++;
    if (out) *(BYTE *)out = 0x42;
    *len = 1;
    return TRUE;
}
static void test_oid_functions(void)
{
    HCRYPTOIDFUNCSET set = CryptInitOIDFunctionSet(CRYPT_OID_ENCODE_OBJECT_EX_FUNC, 0);
    CHECK(set != NULL && CryptInitOIDFunctionSet(CRYPT_OID_ENCODE_OBJECT_EX_FUNC, 0) == set);
    CHECKERR(CryptInitOIDFunctionSet(NULL, 0), E_INVALIDARG);
    void *fn = (void *)1; HCRYPTOIDFUNCADDR hf = (HCRYPTOIDFUNCADDR)1;
    CHECKERR(CryptGetOIDFunctionAddress(set, X509_ASN_ENCODING, "1.2.3.4.5.6.7", 0, &fn, &hf), ERROR_FILE_NOT_FOUND);
    CHECK(!fn && !hf);
    CRYPT_OID_FUNC_ENTRY e = { "1.2.3.4.5.6.7", (void *)my_encoder };
    CHECK(CryptInstallOIDFunctionAddress(NULL, X509_ASN_ENCODING, CRYPT_OID_ENCODE_OBJECT_EX_FUNC, 1, &e, 0));
    CHECK(CryptGetOIDFunctionAddress(set, X509_ASN_ENCODING, "1.2.3.4.5.6.7", 0, &fn, &hf) && fn == (void *)my_encoder && hf);
    CHECK(CryptFreeOIDFunctionAddress(hf, 0));
    /* CryptEncodeObjectEx uses an installed encoder for a type it does not know */
    BYTE b[4]; DWORD n = sizeof b; int x = 0;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, "1.2.3.4.5.6.7", &x, 0, NULL, b, &n) && n == 1 && b[0] == 0x42 && my_encoder_calls == 1);
    CHECKERR(CryptInstallOIDFunctionAddress(NULL, X509_ASN_ENCODING, NULL, 1, &e, 0), E_INVALIDARG);
    CHECKERR(CryptGetOIDFunctionAddress(NULL, X509_ASN_ENCODING, "1.2", 0, &fn, &hf), E_INVALIDARG);
}

struct resync_ctx { HCERTSTORE st; volatile LONG stop; };
static DWORD WINAPI resync_worker(void *arg)
{
    struct resync_ctx *ctx = (struct resync_ctx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        CertControlStore(ctx->st, 0, CERT_STORE_CTRL_RESYNC, NULL);
    }
    return 0;
}
/* audit M18: concurrent CertControlStore(RESYNC) must not race unlocked s->loading against readonly/add,
 * and file store commit saves cleanly through atomic unique temp file */
static void test_resync_and_file_save(void)
{
    HKEY rk = NULL;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaCertResync");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaCertResync", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &rk, NULL) == 0);
    if (rk) {
        HCERTSTORE ro = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, CERT_STORE_READONLY_FLAG, rk);
        CHECK(ro != NULL);
        if (ro) {
            struct resync_ctx ctx = { ro, 0 };
            HANDLE th = CreateThread(NULL, 0, resync_worker, &ctx, 0, NULL);
            int bad = 0;
            for (int i = 0; i < 60; i++) {
                /* a read-only registry store must NEVER accept an add even while RESYNC runs concurrently */
                if (CertAddEncodedCertificateToStore(ro, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_ALWAYS, NULL)) bad++;
            }
            InterlockedExchange(&ctx.stop, 1);
            if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
            CHECK(bad == 0);
            CertCloseStore(ro, 0);
        }
        RegCloseKey(rk);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaCertResync");
    }
    /* atomic file store commit roundtrip */
    WCHAR fp[MAX_PATH];
    GetTempPathW(MAX_PATH, fp);
    wcscat(fp, L"titania_atomic_store.sst");
    DeleteFileW(fp);
    HCERTSTORE fs = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, fp);
    CHECK(fs != NULL);
    if (fs) {
        CHECK(CertAddEncodedCertificateToStore(fs, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_ALWAYS, NULL));
        CHECK(CertControlStore(fs, CERT_STORE_CTRL_COMMIT_FORCE_FLAG, CERT_STORE_CTRL_COMMIT, NULL));
        CertCloseStore(fs, 0);
        HCERTSTORE fs2 = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, fp);
        CHECK(fs2 != NULL);
        if (fs2) {
            PCCERT_CONTEXT c = CertEnumCertificatesInStore(fs2, NULL);
            CHECK(c != NULL && c->cbCertEncoded == sizeof fx_root_der && !memcmp(c->pbCertEncoded, fx_root_der, sizeof fx_root_der));
            if (c) CertFreeCertificateContext(c);
            CertCloseStore(fs2, 0);
        }
    }
    DeleteFileW(fp);
}

/* Audit Part 4 #18: concurrent multi-process dpapi.key initialization must never fail on EEXIST
 * and all racing processes must converge on the exact same key */
static int run_dpapi_race_child(const char *out_path)
{
    BYTE buf[16] = "0123456789ABCDEF";
    if (!CryptProtectMemory(buf, sizeof buf, CRYPTPROTECTMEMORY_CROSS_PROCESS)) return 2;
    if (!memcmp(buf, "0123456789ABCDEF", sizeof buf)) return 3;
    DATA_BLOB in = { 16, (BYTE *)"dpapi-race-check" }, enc = { 0 }, dec = { 0 };
    if (!CryptProtectData(&in, L"race", NULL, NULL, NULL, 0, &enc)) return 4;
    BOOL uok = CryptUnprotectData(&enc, NULL, NULL, NULL, NULL, 0, &dec);
    BOOL match = uok && dec.cbData == in.cbData && !memcmp(dec.pbData, in.pbData, in.cbData);
    LocalFree(enc.pbData);
    if (dec.pbData) LocalFree(dec.pbData);
    if (!match) return 5;
    HANDLE f = CreateFileA(out_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 6;
    DWORD wn = 0;
    BOOL wok = WriteFile(f, buf, sizeof buf, &wn, NULL) && wn == sizeof buf;
    CloseHandle(f);
    return wok ? 0 : 7;
}
static void test_dpapi_key_race(void)
{
    char base[MAX_PATH];
    if (!GetEnvironmentVariableA("TITANIA_PREFIX", base, sizeof base) || !base[0]) return;
    char self[MAX_PATH], tmp[MAX_PATH];
    if (!GetModuleFileNameA(NULL, self, sizeof self) || !GetTempPathA(sizeof tmp, tmp)) return;
    char key_win[MAX_PATH + 32];
    snprintf(key_win, sizeof key_win, "Z:%s/dpapi.key", base);
    enum { NPROCS = 6 };
    for (int round = 0; round < 3; round++) {
        DeleteFileA(key_win);
        HANDLE procs[NPROCS] = { 0 };
        char outs[NPROCS][MAX_PATH + 64];
        for (int i = 0; i < NPROCS; i++) {
            snprintf(outs[i], sizeof outs[i], "%sdpapi_race_%lu_%d_%d.bin", tmp, (unsigned long)GetCurrentProcessId(), round, i);
            DeleteFileA(outs[i]);
            char cmd[MAX_PATH * 2 + 96];
            snprintf(cmd, sizeof cmd, "\"%s\" dpapi_race \"%s\"", self, outs[i]);
            STARTUPINFOA si = { sizeof si };
            PROCESS_INFORMATION pi = { 0 };
            if (CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
                CloseHandle(pi.hThread);
                procs[i] = pi.hProcess;
            }
        }
        BYTE ref[16] = { 0 };
        int ok_count = 0;
        for (int i = 0; i < NPROCS; i++) {
            CHECK(procs[i] != NULL);
            if (!procs[i]) continue;
            CHECK(WaitForSingleObject(procs[i], 15000) == WAIT_OBJECT_0);
            DWORD code = 99;
            GetExitCodeProcess(procs[i], &code);
            CHECK(code == 0);
            CloseHandle(procs[i]);
            HANDLE f = CreateFileA(outs[i], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            BYTE got[16] = { 0 }; DWORD rn = 0;
            BOOL rok = f != INVALID_HANDLE_VALUE && ReadFile(f, got, sizeof got, &rn, NULL) && rn == sizeof got;
            if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
            CHECK(rok);
            if (rok) {
                if (ok_count == 0) memcpy(ref, got, sizeof ref);
                else CHECK(!memcmp(ref, got, sizeof ref));
                ok_count++;
            }
            DeleteFileA(outs[i]);
        }
        CHECK(ok_count == NPROCS);
        HANDLE kf = CreateFileA(key_win, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(kf != INVALID_HANDLE_VALUE && GetFileSize(kf, NULL) == 32);
        if (kf != INVALID_HANDLE_VALUE) CloseHandle(kf);
    }
}

/* ---- Topic 366: D2 (CertAddStoreToCollection optional NULL sibling) &
 * D3 (CRYPT_E_NOT_FOUND on NULL hCertStore in enum/find/get/chain calls, freeing prev) */
static void test_optional_null_stores(void)
{
    DWORD fake_store[16] = { 0 };
    HCERTSTORE bad = (HCERTSTORE)fake_store;

    /* D2: CertAddStoreToCollection with hSiblingStore == NULL is a valid no-op on a collection store */
    HCERTSTORE coll = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(coll && mem);
    CHECK(CertAddEncodedCertificateToStore(mem, X509_ASN_ENCODING, fx_leaf_der, sizeof fx_leaf_der, CERT_STORE_ADD_NEW, NULL));
    CHECK(CertAddStoreToCollection(coll, mem, 0, 0));
    CHECK(CertAddStoreToCollection(coll, NULL, 0, 0));
    CHECK(count_certs(coll) == 1);
    CHECKERR(CertAddStoreToCollection(coll, bad, 0, 0), E_INVALIDARG);
    CHECKERR(CertAddStoreToCollection(mem, NULL, 0, 0), E_INVALIDARG);
    CHECKERR(CertAddStoreToCollection(NULL, NULL, 0, 0), E_INVALIDARG);
    CertCloseStore(coll, 0);

    /* D3: NULL store -> CRYPT_E_NOT_FOUND (and releases prev); non-NULL invalid store -> E_INVALIDARG */
    PCCERT_CONTEXT leaf = CertEnumCertificatesInStore(mem, NULL);
    CHECK(leaf != NULL);
    CHECKERR(CertEnumCertificatesInStore(NULL, NULL), CRYPT_E_NOT_FOUND);
    CHECKERR(CertEnumCertificatesInStore(NULL, CertDuplicateCertificateContext(leaf)), CRYPT_E_NOT_FOUND);
    CHECKERR(CertEnumCertificatesInStore(bad, NULL), E_INVALIDARG);
    CHECKERR(CertEnumCertificatesInStore(bad, CertDuplicateCertificateContext(leaf)), E_INVALIDARG);
    {
        typedef const void *(WINAPI *enum_ctx_t)(DWORD, HCERTSTORE, const void *);
        enum_ctx_t pCertEnumContextsInStore = (enum_ctx_t)GetProcAddress(GetModuleHandleA("crypt32.dll"), "CertEnumContextsInStore");
        CHECK(pCertEnumContextsInStore != NULL);
        if (pCertEnumContextsInStore) {
            CHECKERR(pCertEnumContextsInStore(CERT_STORE_CERTIFICATE_CONTEXT, NULL, NULL), CRYPT_E_NOT_FOUND);
            CHECKERR(pCertEnumContextsInStore(CERT_STORE_CERTIFICATE_CONTEXT, bad, NULL), E_INVALIDARG);
        }
    }

    CHECKERR(CertFindCertificateInStore(NULL, X509_ASN_ENCODING, 0, CERT_FIND_ANY, NULL, NULL), E_INVALIDARG);
    CHECKERR(CertFindCertificateInStore(NULL, X509_ASN_ENCODING, 0, CERT_FIND_ANY, NULL, CertDuplicateCertificateContext(leaf)), E_INVALIDARG);
    CHECKERR(CertFindCertificateInStore(bad, X509_ASN_ENCODING, 0, CERT_FIND_ANY, NULL, NULL), E_INVALIDARG);
    CHECKERR(CertGetSubjectCertificateFromStore(NULL, X509_ASN_ENCODING, leaf->pCertInfo), E_INVALIDARG);
    CHECKERR(CertGetSubjectCertificateFromStore(bad, X509_ASN_ENCODING, leaf->pCertInfo), E_INVALIDARG);

    DWORD flags = CERT_STORE_SIGNATURE_FLAG;
    CHECKERR(CertGetIssuerCertificateFromStore(NULL, leaf, NULL, &flags), CRYPT_E_NOT_FOUND);
    CHECKERR(CertGetIssuerCertificateFromStore(NULL, leaf, CertDuplicateCertificateContext(leaf), &flags), CRYPT_E_NOT_FOUND);
    CHECKERR(CertGetIssuerCertificateFromStore(bad, leaf, NULL, &flags), E_INVALIDARG);
    PCCERT_CONTEXT root = mk(fx_root_der, sizeof fx_root_der);
    CHECK(root != NULL);
    CHECKERR(CertGetIssuerCertificateFromStore(NULL, root, NULL, &flags), CRYPT_E_NOT_FOUND);
    CertFreeCertificateContext(root);

    /* CRL & CTL enum/find/get on NULL vs invalid non-NULL store */
    PCCRL_CONTEXT crl = NULL;
    CHECK(CertAddEncodedCRLToStore(mem, X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl, CERT_STORE_ADD_NEW, &crl) && crl);
    CHECKERR(CertEnumCRLsInStore(NULL, NULL), CRYPT_E_NOT_FOUND);
    CHECKERR(CertEnumCRLsInStore(NULL, CertDuplicateCRLContext(crl)), CRYPT_E_NOT_FOUND);
    CHECKERR(CertEnumCRLsInStore(bad, NULL), E_INVALIDARG);
    CHECKERR(CertFindCRLInStore(NULL, X509_ASN_ENCODING, 0, CRL_FIND_ANY, NULL, NULL), CRYPT_E_NOT_FOUND);
    CHECKERR(CertFindCRLInStore(NULL, X509_ASN_ENCODING, 0, CRL_FIND_ANY, NULL, CertDuplicateCRLContext(crl)), CRYPT_E_NOT_FOUND);
    CHECKERR(CertFindCRLInStore(bad, X509_ASN_ENCODING, 0, CRL_FIND_ANY, NULL, NULL), E_INVALIDARG);
    flags = 0;
    CHECKERR(CertGetCRLFromStore(NULL, leaf, NULL, &flags), CRYPT_E_NOT_FOUND);
    CHECKERR(CertGetCRLFromStore(NULL, leaf, CertDuplicateCRLContext(crl), &flags), CRYPT_E_NOT_FOUND);
    CHECKERR(CertGetCRLFromStore(bad, leaf, NULL, &flags), E_INVALIDARG);
    CHECKERR(CertEnumCTLsInStore(NULL, NULL), CRYPT_E_NOT_FOUND);
    CHECKERR(CertEnumCTLsInStore(bad, NULL), E_INVALIDARG);
    CHECKERR(CertFindCTLInStore(NULL, X509_ASN_ENCODING, 0, CTL_FIND_ANY, NULL, NULL), CRYPT_E_NOT_FOUND);
    CHECKERR(CertFindCTLInStore(bad, X509_ASN_ENCODING, 0, CTL_FIND_ANY, NULL, NULL), E_INVALIDARG);

    /* CertFindChainInStore on NULL vs invalid non-NULL store (including releasing prev chain) */
    CERT_CHAIN_FIND_BY_ISSUER_PARA fbi; memset(&fbi, 0, sizeof fbi); fbi.cbSize = sizeof fbi;
    CHECKERR(CertFindChainInStore(NULL, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &fbi, NULL), CRYPT_E_NOT_FOUND);
    CHECKERR(CertFindChainInStore(bad, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &fbi, NULL), E_INVALIDARG);
    PCCERT_CHAIN_CONTEXT ch = CertFindChainInStore(mem, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &fbi, NULL);
    CHECK(ch != NULL);
    if (ch) CHECKERR(CertFindChainInStore(NULL, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &fbi, ch), CRYPT_E_NOT_FOUND);

    /* Verify every prev reference passed to NULL/bad store calls was properly released (no leaked refs) */
    CertFreeCRLContext(crl);
    CertFreeCertificateContext(leaf);
    CHECK(CertCloseStore(mem, CERT_CLOSE_STORE_CHECK_FLAG));
}

/* Topic 385: Canonical X.509 Name matching in CertCompareCertificateName, CertCompareCertificate,
 * and CertGetSubjectCertificateFromStore (matching OpenSSL PKCS#7 canonicalization across
 * PrintableString/UTF8String, case, and collapsed whitespace). */
static void test_canonical_name_matching(void)
{
    /* CN=Titania Test (PrintableString) vs CN="  titania   TEST  " (UTF8String) vs CN=Other Name */
    static const BYTE dn_print[] = {
        0x30, 0x17, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x13, 0x0c, 'T','i','t','a','n','i','a',' ','T','e','s','t'
    };
    static const BYTE dn_utf8_ws[] = {
        0x30, 0x1d, 0x31, 0x1b, 0x30, 0x19, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c, 0x12, ' ',' ','t','i','t','a','n','i','a',' ',' ',' ','T','E','S','T',' ',' '
    };
    static const BYTE dn_other[] = {
        0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x13, 0x0a, 'O','t','h','e','r',' ','N','a','m','e'
    };
    CERT_NAME_BLOB b_print = { sizeof dn_print, (BYTE *)dn_print };
    CERT_NAME_BLOB b_utf8  = { sizeof dn_utf8_ws, (BYTE *)dn_utf8_ws };
    CERT_NAME_BLOB b_other = { sizeof dn_other, (BYTE *)dn_other };
    /* Win11 CertCompareCertificateName is byte-exact memcmp (CertCompareCertificate / CertGetSubjectCertificateFromStore do canonical X.509 matching) */
    CHECK(!CertCompareCertificateName(X509_ASN_ENCODING, &b_print, &b_utf8));
    CHECK(!CertCompareCertificateName(X509_ASN_ENCODING, &b_utf8, &b_print));
    CHECK(CertCompareCertificateName(X509_ASN_ENCODING, &b_print, &b_print));
    CHECK(!CertCompareCertificateName(X509_ASN_ENCODING, &b_print, &b_other));
    /* Review 385 L1: NULL pbData with non-zero cbData, malformed DER, and trailing garbage bytes */
    {
        CERT_NAME_BLOB b_null = { 4, NULL };
        CHECK(!CertCompareCertificateName(X509_ASN_ENCODING, &b_null, &b_null));
        static const BYTE bad1[] = { 0x30, 0xFF, 0x01 };
        static const BYTE bad2[] = { 0x30, 0xFF, 0x02 };
        CERT_NAME_BLOB b_bad1 = { sizeof bad1, (BYTE *)bad1 };
        CERT_NAME_BLOB b_bad2 = { sizeof bad2, (BYTE *)bad2 };
        CHECK(!CertCompareCertificateName(X509_ASN_ENCODING, &b_bad1, &b_bad2));
        BYTE trail[sizeof dn_print + 1];
        memcpy(trail, dn_print, sizeof dn_print);
        trail[sizeof dn_print] = 0x00;
        CERT_NAME_BLOB b_trail = { sizeof trail, trail };
        CHECK(!CertCompareCertificateName(X509_ASN_ENCODING, &b_trail, &b_utf8));
        CHECK(!CertCompareCertificateName(X509_ASN_ENCODING, &b_utf8, &b_trail));
    }

    /* Mutate a copy of leaf->pCertInfo->Issuer (flip ASCII case + PrintableString<->UTF8String tag)
     * and verify CertCompareCertificate and CertGetSubjectCertificateFromStore still match leaf. */
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    PCCERT_CONTEXT leaf = NULL;
    CHECK(mem && CertAddEncodedCertificateToStore(mem, X509_ASN_ENCODING, fx_leaf_der, sizeof fx_leaf_der, CERT_STORE_ADD_NEW, &leaf) && leaf);
    if (leaf) {
        DWORD n = leaf->pCertInfo->Issuer.cbData;
        BYTE *alt = (BYTE *)malloc(n);
        CHECK(alt != NULL);
        if (alt) {
            memcpy(alt, leaf->pCertInfo->Issuer.pbData, n);
            /* Find first PrintableString (0x13) or UTF8String (0x0c) inside an RDN AttributeValue
             * (preceded by a short OID 06 03 55 04 ..) and flip tag + ASCII letter case. */
            int mutated = 0;
            for (DWORD i = 5; i + 2 < n; i++) {
                if (alt[i - 5] == 0x06 && alt[i - 4] == 0x03 && alt[i - 3] == 0x55 && alt[i - 2] == 0x04 &&
                    (alt[i] == 0x13 || alt[i] == 0x0c)) {
                    DWORD slen = alt[i + 1];
                    if (i + 2 + slen <= n && slen > 0) {
                        alt[i] = (alt[i] == 0x13) ? 0x0c : 0x13;
                        for (DWORD j = 0; j < slen; j++) {
                            BYTE ch = alt[i + 2 + j];
                            if (ch >= 'A' && ch <= 'Z') { alt[i + 2 + j] = (BYTE)(ch + 32); mutated = 1; }
                            else if (ch >= 'a' && ch <= 'z') { alt[i + 2 + j] = (BYTE)(ch - 32); mutated = 1; }
                        }
                        if (mutated) break;
                    }
                }
            }
            CHECK(mutated && memcmp(alt, leaf->pCertInfo->Issuer.pbData, n) != 0);
            CERT_INFO probe; memset(&probe, 0, sizeof probe);
            probe.Issuer.cbData = n;
            probe.Issuer.pbData = alt;
            probe.SerialNumber = leaf->pCertInfo->SerialNumber;
            CHECK(!CertCompareCertificateName(X509_ASN_ENCODING, &probe.Issuer, &leaf->pCertInfo->Issuer));
            CHECK(CertCompareCertificate(X509_ASN_ENCODING, &probe, leaf->pCertInfo));
            PCCERT_CONTEXT found = CertGetSubjectCertificateFromStore(mem, X509_ASN_ENCODING, &probe);
            CHECK(found != NULL && found->cbCertEncoded == leaf->cbCertEncoded &&
                  !memcmp(found->pbCertEncoded, leaf->pbCertEncoded, leaf->cbCertEncoded));
            if (found) CertFreeCertificateContext(found);
            free(alt);
        }
        CertFreeCertificateContext(leaf);
    }
    if (mem) CHECK(CertCloseStore(mem, CERT_CLOSE_STORE_CHECK_FLAG));
}

/* advapi32's handles: one that is none is an invalid parameter, for every function */
static void test_capi_handles(void)
{
    HCRYPTPROV p = 0; HCRYPTHASH h; HCRYPTKEY k; BYTE b = 0; DWORD n = 1;
    CHECKERR(CryptContextAddRef(0xdeadbeef, NULL, 0), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptCreateHash(0xdeadbeef, CALG_SHA1, 0, 0, &h), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptGenRandom(0, 1, &b), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptHashData(0, &b, 1, 0), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptSetHashParam(0xdeadbeef, HP_HASHVAL, &b, 0), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptDestroyHash(0), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptDestroyKey(0xdeadbeef), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptEncrypt(0xdeadbeef, 0, TRUE, 0, &b, &n, 1), ERROR_INVALID_PARAMETER);
    CHECKERR(CryptGetUserKey(0xdeadbeef, AT_SIGNATURE, &k), ERROR_INVALID_PARAMETER);
    /* CryptReleaseContext with flags is an error that still releases the context */
    CHECKERR(CryptReleaseContext(0, 0), ERROR_INVALID_PARAMETER);
    BOOL got = CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
    if (!got) { printf("FAIL line %d: CryptAcquireContext %lu\n", __LINE__, GetLastError()); fails++; return; }
    CHECKERR(CryptReleaseContext(p, 1), (DWORD)NTE_BAD_FLAGS);
    CHECKERR(CryptReleaseContext(p, 0), ERROR_INVALID_PARAMETER);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "dpapi_race")) return run_dpapi_race_child(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "policy_debug")) {
        test_policy_debug_and_align();
        printf("%d checks, %d failures\n", checks, fails);
        if (!fails) printf("CRYPT32 POLICY DEBUG OK\n");
        return fails != 0;
    }
    test_integers();
    test_times();
    test_names();
    test_extensions_asn1();
    test_oid_info();
    test_contexts();
    test_memory_store();
    test_links_and_collections();
    test_properties();
    test_serialization();
    test_system_and_registry_stores();
    test_find();
    test_name_strings();
    test_chains();
    test_policy_debug_and_align();
    test_microsoft_chain();
    test_auto_root_update();
    test_root_rules();
    if (argc > 1) test_auto_root_http(atoi(argv[1]));
    test_weak_signatures();
    test_find_chain();
    test_capi_rsa();
    test_ncrypt();
    test_cert_keys();
    test_pfx();
    test_protect_memory();
    test_messages();
    test_oid_functions();
    test_resync_and_file_save();
    test_dpapi_key_race();
    test_optional_null_stores();
    test_canonical_name_matching();
    printf("%d checks, %d failures\n", checks, fails);
    test_capi_handles();
    if (!fails) printf("CRYPT32 OK\n");
    return fails != 0;
}
