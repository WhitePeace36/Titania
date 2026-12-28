/*
 * Hunt-15 P4B Crypto / Cert / ASN.1 / WinTrust regression tests:
 *   - H15H-2  (msasn1.cpp): re-entrant ASN1_CloseDecoder during ASN1_Decode (pin/closing guard)
 *   - H15H-4  (crypt_chain.cpp): CertVerifyCertificateChainPolicy EV empty chain & unvalidated guest chain
 *   - H15H-12 (crypto.cpp): SslExpandTrafficKeys with phClientKey == NULL && phServerKey != NULL
 *   - H15H-13 (msasn1.cpp): ASN1PERDecS8Val/S16Val/S32Val sign-extension for narrow bit widths
 *   - H15H-14 (crypt32_ext.cpp): CryptEnumKeyIdentifierProperties & CertEnumSystemStoreLocation return FALSE on callback stop
 *   - H15H-15 (crypt32_ext.cpp): CryptDecodeMessage dwMsgTypeFlags bit shift, *pdwInnerContentType, and CMSG_ENVELOPED *ppXchgCert
 *   - H15H-16 (crypt_cert.cpp): CertIsRDNAttrsInCertificateName UTF-16LE case-insensitive compare (no bytewise tolower)
 *   - H15H-18 (wintrust_cat.cpp): WVTAsn1SpcSpAgencyInfoEncode/Decode ASCII SpcString (0x81) + [0]/[2]/[3] fields
 *   - H15H-19 (wintrust_cat.cpp): CryptCATCDFEnumCatAttributes & CryptCATCDFEnumAttributes SEH unwind cleanup
 *   - H15H-23 (crypt_cert.cpp): CertGetValidUsages fails on invalid cert / corrupt EKU instead of skipping
 *   - H15H-24 (crypt_asn1.cpp): e_unicode_value UNIVERSAL string unpaired high surrogate check
 *   - H15H-25 (cryptui.cpp): CryptUIWizImport enforces ALLOW_CERT/CRL/CTL flags in CRYPTUI_WIZ_IMPORT_FILE branch
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx { DWORD code; };

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static PCCERT_CONTEXT make_self_cert(const char *cn, const char *eku_oid, BOOL corrupt_eku)
{
    BYTE name_blob[128];
    DWORD name_cb = sizeof(name_blob);
    if (!CertStrToNameA(X509_ASN_ENCODING, cn, CERT_X500_NAME_STR,
                        NULL, name_blob, &name_cb, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { name_cb, name_blob };
    CERT_EXTENSIONS exts;
    CERT_EXTENSION ext;
    BYTE eku_der[64];
    DWORD eku_cb = sizeof(eku_der);
    memset(&exts, 0, sizeof(exts));
    memset(&ext, 0, sizeof(ext));

    if (corrupt_eku) {
        static BYTE bad_der[4] = { 0x30, 0x10, 0x06, 0x02 }; /* truncated SEQUENCE */
        ext.pszObjId = (LPSTR)szOID_ENHANCED_KEY_USAGE;
        ext.fCritical = FALSE;
        ext.Value.cbData = sizeof(bad_der);
        ext.Value.pbData = bad_der;
        exts.cExtension = 1;
        exts.rgExtension = &ext;
    } else if (eku_oid) {
        LPSTR oids[1] = { (LPSTR)eku_oid };
        CERT_ENHKEY_USAGE usage = { 1, oids };
        if (!CryptEncodeObject(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, &usage, eku_der, &eku_cb))
            return NULL;
        ext.pszObjId = (LPSTR)szOID_ENHANCED_KEY_USAGE;
        ext.fCritical = FALSE;
        ext.Value.cbData = eku_cb;
        ext.Value.pbData = eku_der;
        exts.cExtension = 1;
        exts.rgExtension = &ext;
    }

    return CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, exts.cExtension ? &exts : NULL);
}

/* ==================================================================
 * 1. H15H-2 & H15H-13 (msasn1.cpp)
 * ================================================================== */
typedef uint8_t  T_ASN1octet;
typedef uint32_t T_ASN1uint32;
typedef int32_t  T_ASN1int32;
typedef int16_t  T_ASN1int16;
typedef int8_t   T_ASN1int8;
typedef int32_t  T_ASN1error;
typedef uint32_t T_ASN1rule;
typedef uint32_t T_ASN1magic;

typedef struct T_ASN1module_s *T_ASN1module;
typedef struct T_ASN1decoding_s {
    T_ASN1magic   magic;
    T_ASN1uint32  version;
    T_ASN1module  module;
    T_ASN1octet  *buf;
    T_ASN1uint32  size;
    T_ASN1uint32  len;
    T_ASN1error   err;
    T_ASN1uint32  bit;
    T_ASN1octet  *pos;
    T_ASN1uint32  cbExtraHeader;
    T_ASN1rule    eRule;
    T_ASN1uint32  dwFlags;
} *T_ASN1decoding;

typedef void (WINAPI *T_ASN1GenericFun)(void);
typedef void (WINAPI *T_ASN1FreeFun)(void *);
typedef T_ASN1int32 (WINAPI *T_ASN1BerDecFun)(T_ASN1decoding, T_ASN1uint32, void *);
typedef T_ASN1module (WINAPI *pfn_ASN1_CreateModule)(T_ASN1uint32, T_ASN1rule, T_ASN1uint32, T_ASN1uint32,
                                                   const T_ASN1GenericFun *, const T_ASN1GenericFun *,
                                                   const T_ASN1FreeFun *, const T_ASN1uint32 *, T_ASN1magic);
typedef void (WINAPI *pfn_ASN1_CloseModule)(T_ASN1module);
typedef T_ASN1error (WINAPI *pfn_ASN1_CreateDecoderEx)(T_ASN1module, T_ASN1decoding *, T_ASN1octet *, T_ASN1uint32, T_ASN1decoding, T_ASN1uint32);
typedef void (WINAPI *pfn_ASN1_CloseDecoder)(T_ASN1decoding);
typedef T_ASN1error (WINAPI *pfn_ASN1_Decode)(T_ASN1decoding, void **, T_ASN1uint32, T_ASN1uint32, T_ASN1octet *, T_ASN1uint32);
typedef void (WINAPI *pfn_ASN1_FreeDecoded)(T_ASN1decoding, void *, T_ASN1uint32);
typedef int (WINAPI *pfn_ASN1PERDecS8Val)(T_ASN1decoding, T_ASN1int8 *, T_ASN1uint32);
typedef int (WINAPI *pfn_ASN1PERDecS16Val)(T_ASN1decoding, T_ASN1int16 *, T_ASN1uint32);
typedef int (WINAPI *pfn_ASN1PERDecS32Val)(T_ASN1decoding, T_ASN1int32 *, T_ASN1uint32);

static pfn_ASN1_CloseDecoder    g_asn1_close_dec = NULL;
static pfn_ASN1_CreateDecoderEx g_asn1_create_dec = NULL;
static pfn_ASN1_Decode          g_asn1_decode = NULL;
static T_ASN1module             g_asn1_mod = NULL;
static T_ASN1decoding           g_asn1_recycled = NULL;
static int                      g_asn1_cb_mode = 0;
static T_ASN1octet              g_asn1_buf2[8] = { 0x05, 0x00 };

static T_ASN1int32 WINAPI reentrant_ber_dec(T_ASN1decoding dec, T_ASN1uint32 tag, void *out)
{
    (void)tag; (void)out;
    g_asn1_close_dec(dec);
    if (g_asn1_cb_mode == 0) {
        /* Try to recycle freed slot into a fresh decoder; UAF in ASN1_Decode will clobber dec2->err */
        g_asn1_recycled = NULL;
        g_asn1_create_dec(g_asn1_mod, &g_asn1_recycled, g_asn1_buf2, sizeof(g_asn1_buf2), NULL, 0);
        return 0; /* force error path writing pDecoderInfo->err = ASN1_ERR_CORRUPT */
    }
    if (g_asn1_cb_mode == 1) {
        g_asn1_recycled = NULL;
        g_asn1_create_dec(g_asn1_mod, &g_asn1_recycled, g_asn1_buf2, sizeof(g_asn1_buf2), NULL, 0);
        dec->pos += 2;
        return 1; /* force success path writing pDecoderInfo->len */
    }
    RaiseException(0xE0001502u, 0, 0, NULL);
    return 0;
}

static void WINAPI dummy_free_pdu(void *p) { (void)p; }
static T_ASN1int32 WINAPI dummy_ber_enc(void *e, T_ASN1uint32 t, void *d) { (void)e; (void)t; (void)d; return 1; }

struct asn1_seh_arg { T_ASN1decoding dec; void *out; T_ASN1octet *buf; T_ASN1uint32 sz; };
static void call_asn1_decode_seh(void *p)
{
    struct asn1_seh_arg *a = (struct asn1_seh_arg *)p;
    g_asn1_decode(a->dec, &a->out, 0, 0x00001000u /* ASN1DECODE_SETBUFFER */, a->buf, a->sz);
}

static void test_h15h_2_and_13_msasn1(void)
{
    HMODULE hm = LoadLibraryA("msasn1.dll");
    CHECK(hm != NULL, "LoadLibrary(msasn1.dll)");
    if (!hm) return;

    pfn_ASN1_CreateModule    pCreateMod  = (pfn_ASN1_CreateModule)(void *)GetProcAddress(hm, "ASN1_CreateModule");
    pfn_ASN1_CloseModule     pCloseMod   = (pfn_ASN1_CloseModule)(void *)GetProcAddress(hm, "ASN1_CloseModule");
    pfn_ASN1_CreateDecoderEx pCreateDec  = (pfn_ASN1_CreateDecoderEx)(void *)GetProcAddress(hm, "ASN1_CreateDecoderEx");
    pfn_ASN1_CloseDecoder    pCloseDec   = (pfn_ASN1_CloseDecoder)(void *)GetProcAddress(hm, "ASN1_CloseDecoder");
    pfn_ASN1_Decode          pDecode     = (pfn_ASN1_Decode)(void *)GetProcAddress(hm, "ASN1_Decode");
    pfn_ASN1_FreeDecoded     pFreeDec    = (pfn_ASN1_FreeDecoded)(void *)GetProcAddress(hm, "ASN1_FreeDecoded");
    pfn_ASN1PERDecS8Val      pPerS8      = (pfn_ASN1PERDecS8Val)(void *)GetProcAddress(hm, "ASN1PERDecS8Val");
    pfn_ASN1PERDecS16Val     pPerS16     = (pfn_ASN1PERDecS16Val)(void *)GetProcAddress(hm, "ASN1PERDecS16Val");
    pfn_ASN1PERDecS32Val     pPerS32     = (pfn_ASN1PERDecS32Val)(void *)GetProcAddress(hm, "ASN1PERDecS32Val");
    CHECK(pCreateMod && pCloseMod && pCreateDec && pCloseDec && pDecode && pFreeDec && pPerS8 && pPerS16 && pPerS32,
          "msasn1 exports");
    if (!pCreateMod || !pCloseMod || !pCreateDec || !pCloseDec || !pDecode || !pFreeDec || !pPerS8 || !pPerS16 || !pPerS32)
        return;

    /* H15H-2: re-entrant ASN1_CloseDecoder during ASN1_Decode */
    g_asn1_close_dec = pCloseDec;
    g_asn1_create_dec = pCreateDec;
    g_asn1_decode = pDecode;
    const T_ASN1GenericFun encs[1] = { (T_ASN1GenericFun)dummy_ber_enc };
    const T_ASN1GenericFun decs[1] = { (T_ASN1GenericFun)reentrant_ber_dec };
    const T_ASN1FreeFun    frees[1] = { dummy_free_pdu };
    const T_ASN1uint32     szs[1]  = { 16 };
    T_ASN1module mod = pCreateMod(0x00010000u, 0x00000100u /* ASN1_BER_RULE_DER */, 0, 1, encs, decs, frees, szs, 0x15021502u);
    CHECK(mod != NULL, "ASN1_CreateModule BER");
    if (mod) {
        g_asn1_mod = mod;
        T_ASN1octet inbuf[4] = { 0x05, 0x00, 0x05, 0x00 };

        /* Mode 0: callback closes dec and returns 0 (error path) */
        g_asn1_cb_mode = 0;
        T_ASN1decoding d1 = NULL;
        CHECK(pCreateDec(mod, &d1, inbuf, sizeof(inbuf), NULL, 0) == 0 && d1 != NULL, "CreateDecoderEx mode0");
        void *out1 = NULL;
        T_ASN1error e1 = pDecode(d1, &out1, 0, 0x00001000u, inbuf, sizeof(inbuf));
        CHECK(e1 < 0 && out1 == NULL, "H15H-2 mode0 decode err=%ld", (long)e1);
        CHECK(g_asn1_recycled != NULL && g_asn1_recycled != d1 && g_asn1_recycled->err == 0,
              "H15H-2 mode0 UAF: recycled=%p d1=%p err=%ld",
              (void *)g_asn1_recycled, (void *)d1, g_asn1_recycled ? (long)g_asn1_recycled->err : -999L);
        if (g_asn1_recycled) { pCloseDec(g_asn1_recycled); g_asn1_recycled = NULL; }

        /* Mode 1: callback closes dec and returns 1 (success path) */
        g_asn1_cb_mode = 1;
        T_ASN1decoding d2 = NULL;
        CHECK(pCreateDec(mod, &d2, inbuf, sizeof(inbuf), NULL, 0) == 0 && d2 != NULL, "CreateDecoderEx mode1");
        void *out2 = NULL;
        T_ASN1error e2 = pDecode(d2, &out2, 0, 0x00001000u, inbuf, sizeof(inbuf));
        CHECK(e2 == 1002 /* ASN1_WRN_NOEOD */ && out2 != NULL, "H15H-2 mode1 decode err=%ld", (long)e2);
        CHECK(g_asn1_recycled != NULL && g_asn1_recycled != d2 && g_asn1_recycled->len == 0,
              "H15H-2 mode1 UAF: recycled=%p d2=%p len=%lu",
              (void *)g_asn1_recycled, (void *)d2, g_asn1_recycled ? (unsigned long)g_asn1_recycled->len : 999UL);
        if (out2) pFreeDec(NULL, out2, 0xFFFFFFFFu);
        if (g_asn1_recycled) { pCloseDec(g_asn1_recycled); g_asn1_recycled = NULL; }

        /* Mode 2: callback closes dec and raises SEH */
        g_asn1_cb_mode = 2;
        T_ASN1decoding d3 = NULL;
        CHECK(pCreateDec(mod, &d3, inbuf, sizeof(inbuf), NULL, 0) == 0 && d3 != NULL, "CreateDecoderEx mode2");
        struct asn1_seh_arg sa = { d3, NULL, inbuf, sizeof(inbuf) };
        struct seh_ctx sctx = { 0 };
        CHECK(seh_call(call_asn1_decode_seh, &sa, &sctx) == 1 && sctx.code == 0xE0001502u,
              "H15H-2 mode2 SEH unwind code=0x%lx", (unsigned long)sctx.code);

        pCloseMod(mod);
    }

    /* H15H-13: ASN1PERDecS8Val / S16Val / S32Val sign-extension */
    T_ASN1module pmod = pCreateMod(0x00010000u, 0x00000001u /* ASN1_PER_RULE_ALIGNED */, 0, 1, encs, decs, frees, szs, 0x15131513u);
    CHECK(pmod != NULL, "ASN1_CreateModule PER");
    if (pmod) {
        /* Bitstream layout (MSB-first):
         * S8 (4-bit):  1111 (-1), 1000 (-8), 0111 (+7)          -> 12 bits: 0xF8, 0x7...
         * S16 (12-bit): 111111111111 (-1), 100000000000 (-2048), 011111111111 (+2047) -> 36 bits
         * S32 (20-bit): 11111111111111111111 (-1), 10000000000000000000 (-524288) -> 40 bits
         * S32 (1-bit):  1 (-1), 0 (0)                           -> 2 bits
         * Total = 90 bits = 12 bytes:
         *  byte 0: F8
         *  byte 1: 7F   (0111 + 1111)
         *  byte 2: FF   (11111111)
         *  byte 3: 80   (10000000)
         *  byte 4: 07   (0000 + 0111)
         *  byte 5: FF   (11111111)
         *  byte 6: FF   (11111111)
         *  byte 7: FF   (11111111)
         *  byte 8: F8   (1111 + 1000)
         *  byte 9: 00   (00000000)
         *  byte 10: 00  (00000000)
         *  byte 11: 80  (10 + 000000)
         */
        T_ASN1octet bits[12] = { 0xF8, 0x7F, 0xFF, 0x80, 0x07, 0xFF, 0xFF, 0xFF, 0xF8, 0x00, 0x00, 0x80 };
        T_ASN1decoding pd = NULL;
        CHECK(pCreateDec(pmod, &pd, bits, sizeof(bits), NULL, 0) == 0 && pd != NULL, "CreateDecoderEx PER");
        if (pd) {
            T_ASN1int8  s8a = 0, s8b = 0, s8c = 0;
            T_ASN1int16 s16a = 0, s16b = 0, s16c = 0;
            T_ASN1int32 s32a = 0, s32b = 0, s32c = 0, s32d = 0;
            CHECK(pPerS8(pd, &s8a, 4) && s8a == -1, "H15H-13 S8(4) -1 got=%d", (int)s8a);
            CHECK(pPerS8(pd, &s8b, 4) && s8b == -8, "H15H-13 S8(4) -8 got=%d", (int)s8b);
            CHECK(pPerS8(pd, &s8c, 4) && s8c == 7,  "H15H-13 S8(4) +7 got=%d", (int)s8c);
            CHECK(pPerS16(pd, &s16a, 12) && s16a == -1,    "H15H-13 S16(12) -1 got=%d", (int)s16a);
            CHECK(pPerS16(pd, &s16b, 12) && s16b == -2048, "H15H-13 S16(12) -2048 got=%d", (int)s16b);
            CHECK(pPerS16(pd, &s16c, 12) && s16c == 2047,  "H15H-13 S16(12) +2047 got=%d", (int)s16c);
            CHECK(pPerS32(pd, &s32a, 20) && s32a == -1,      "H15H-13 S32(20) -1 got=%ld", (long)s32a);
            CHECK(pPerS32(pd, &s32b, 20) && s32b == -524288, "H15H-13 S32(20) -524288 got=%ld", (long)s32b);
            CHECK(pPerS32(pd, &s32c, 1)  && s32c == -1,      "H15H-13 S32(1) -1 got=%ld", (long)s32c);
            CHECK(pPerS32(pd, &s32d, 1)  && s32d == 0,       "H15H-13 S32(1) 0 got=%ld", (long)s32d);
            pCloseDec(pd);
        }
        pCloseMod(pmod);
    }
}

/* ==================================================================
 * 2. H15H-12 (crypto.cpp): SslExpandTrafficKeys with NULL phClientKey
 * ================================================================== */
typedef LONG (WINAPI *pfn_SslOpenProvider)(ULONG_PTR *, LPCWSTR, DWORD);
typedef LONG (WINAPI *pfn_SslFreeObject)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *pfn_SslDeriveTicketKey)(ULONG_PTR, ULONG_PTR *, const BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SslExpandTraffic)(ULONG_PTR, ULONG_PTR, LPCWSTR, ULONG_PTR, ULONG_PTR *, ULONG_PTR *, DWORD);

static void test_h15h_12_ssl_expand_traffic_keys(void)
{
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(nc != NULL, "LoadLibrary(ncrypt.dll)");
    if (!nc) return;

    pfn_SslOpenProvider    pOpen   = (pfn_SslOpenProvider)(void *)GetProcAddress(nc, "SslOpenProvider");
    pfn_SslFreeObject      pFree   = (pfn_SslFreeObject)(void *)GetProcAddress(nc, "SslFreeObject");
    pfn_SslDeriveTicketKey pDerive = (pfn_SslDeriveTicketKey)(void *)GetProcAddress(nc, "SslDeriveSessionTicketKey");
    pfn_SslExpandTraffic   pExpand = (pfn_SslExpandTraffic)(void *)GetProcAddress(nc, "SslExpandTrafficKeys");
    CHECK(pOpen && pFree && pDerive && pExpand, "ncrypt Ssl* exports");
    if (!pOpen || !pFree || !pDerive || !pExpand) return;

    ULONG_PTR prov = 0, base = 0;
    static const BYTE seed[16] = "h15h12-tls13!!";
    CHECK(pOpen(&prov, NULL, 0) == 0 && prov, "H15H-12 SslOpenProvider");
    CHECK(pDerive(prov, &base, seed, sizeof(seed), 0) == 0 && base, "H15H-12 SslDeriveSessionTicketKey");
    if (prov && base) {
        ULONG_PTR sk = 0, ck = 0;
        LONG rc = pExpand(prov, base, L"SHA256", 0, NULL, &sk, 0);
        CHECK(rc == 0 && sk != 0, "H15H-12 SslExpandTrafficKeys(NULL, &sk) rc=0x%lx sk=%p",
              (unsigned long)rc, (void *)(uintptr_t)sk);
        if (sk) pFree(sk, 0);

        rc = pExpand(prov, base, L"SHA256", 0, &ck, NULL, 0);
        CHECK(rc == 0 && ck != 0, "H15H-12 SslExpandTrafficKeys(&ck, NULL) rc=0x%lx ck=%p",
              (unsigned long)rc, (void *)(uintptr_t)ck);
        if (ck) pFree(ck, 0);

        rc = pExpand(prov, base, L"SHA256", 0, NULL, NULL, 0);
        CHECK(rc == (LONG)NTE_INVALID_PARAMETER, "H15H-12 SslExpandTrafficKeys(NULL, NULL) rc=0x%lx",
              (unsigned long)rc);

        pFree(base, 0);
    }
    if (prov) pFree(prov, 0);
}

/* ==================================================================
 * 4. H15H-14 (crypt32_ext.cpp): Enum callback stop returns FALSE
 * ================================================================== */
static int g_kid_calls = 0;
static BOOL WINAPI kid_stop_cb(const CRYPT_HASH_BLOB *id, DWORD flags, void *res, void *arg,
                               DWORD cprop, DWORD *ids, void **datas, DWORD *lens)
{
    (void)id; (void)flags; (void)res; (void)arg; (void)cprop; (void)ids; (void)datas; (void)lens;
    g_kid_calls++;
    SetLastError(0x12345678u);
    return FALSE;
}

static int g_loc_calls = 0;
static BOOL WINAPI loc_stop_cb(LPCWSTR name, DWORD flags, void *res, void *arg)
{
    (void)name; (void)flags; (void)res; (void)arg;
    g_loc_calls++;
    SetLastError(0x12345679u);
    return FALSE;
}

static void test_h15h_14_enum_stop_false(void)
{
    static BYTE kid_bytes[20] = {
        0x15, 0x14, 0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E
    };
    CRYPT_HASH_BLOB kid = { sizeof(kid_bytes), kid_bytes };
    static BYTE fval[] = { 'h', 0, '1', 0, '5', 0, 0, 0 };
    CRYPT_DATA_BLOB prop_blob = { sizeof(fval), fval };
    CHECK(CryptSetKeyIdentifierProperty(&kid, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL, NULL, &prop_blob),
          "H15H-14 CryptSetKeyIdentifierProperty");

    g_kid_calls = 0;
    BOOL ok = CryptEnumKeyIdentifierProperties(&kid, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL, NULL, NULL, kid_stop_cb);
    DWORD gle = GetLastError();
    CHECK(!ok && g_kid_calls == 1 && gle == 0x12345678u,
          "H15H-14 CryptEnumKeyIdentifierProperties stop ok=%d calls=%d gle=0x%lx",
          ok, g_kid_calls, (unsigned long)gle);

    /* Clean up */
    CryptSetKeyIdentifierProperty(&kid, CERT_FRIENDLY_NAME_PROP_ID, CRYPT_KEYID_DELETE_FLAG, NULL, NULL, NULL);

    g_loc_calls = 0;
    ok = CertEnumSystemStoreLocation(0, NULL, loc_stop_cb);
    gle = GetLastError();
    CHECK(!ok && g_loc_calls == 1 && gle == 0x12345679u,
          "H15H-14 CertEnumSystemStoreLocation stop ok=%d calls=%d gle=0x%lx",
          ok, g_loc_calls, (unsigned long)gle);
}

/* ==================================================================
 * 5. H15H-15 (crypt32_ext.cpp): CryptDecodeMessage pdwInnerContentType & CMSG_ENVELOPED ppXchgCert
 * ================================================================== */
static PCCERT_CONTEXT WINAPI decode_msg_signer_seh_cb(void *pvArg, DWORD enc, PCERT_INFO pInfo, HCERTSTORE hStore)
{
    (void)pvArg; (void)enc; (void)pInfo; (void)hStore;
    RaiseException(0xE0001515u, 0, 0, NULL);
    return NULL;
}

struct dec_msg_seh_arg { CRYPT_VERIFY_MESSAGE_PARA *vp; const BYTE *blob; DWORD cb; };
static void call_decode_msg_seh(void *p)
{
    struct dec_msg_seh_arg *a = (struct dec_msg_seh_arg *)p;
    DWORD mt = 0, it = 0, dcb = 0;
    CryptDecodeMessage(CMSG_SIGNED_FLAG, NULL, a->vp, 0, a->blob, a->cb, 0, &mt, &it, NULL, &dcb, NULL, NULL);
}

static void test_h15h_15_crypt_decode_message(PCCERT_CONTEXT cert)
{
    /* Case A: verified CMSG_SIGNED with embedded cert & inner CMSG_DATA */
    CRYPT_SIGN_MESSAGE_PARA sp;
    memset(&sp, 0, sizeof(sp));
    sp.cbSize = sizeof(sp);
    sp.dwMsgEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;
    sp.pSigningCert = cert;
    sp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    sp.cMsgCert = 1;
    sp.rgpMsgCert = &cert;

    static const BYTE payload[] = "h15h15-signed-msg";
    const BYTE *arr[1] = { payload };
    DWORD szs[1] = { sizeof(payload) - 1 };
    BYTE signed_buf[4096];
    DWORD signed_cb = sizeof(signed_buf);
    CHECK(CryptSignMessage(&sp, FALSE, 1, arr, szs, signed_buf, &signed_cb), "H15H-15 CryptSignMessage");

    CRYPT_VERIFY_MESSAGE_PARA vp;
    memset(&vp, 0, sizeof(vp));
    vp.cbSize = sizeof(vp);
    vp.dwMsgAndCertEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;

    DWORD mtype = 0, inner = 99;
    BYTE dec[256];
    DWORD dec_cb = sizeof(dec);
    PCCERT_CONTEXT xchg = NULL;
    PCCERT_CONTEXT signer = NULL;
    BOOL ok = CryptDecodeMessage(CMSG_SIGNED_FLAG, NULL, &vp, 0, signed_buf, signed_cb, 0,
                                 &mtype, &inner, dec, &dec_cb, &xchg, &signer);
    CHECK(ok && mtype == CMSG_SIGNED && inner == CMSG_DATA && dec_cb == sizeof(payload) - 1 &&
          memcmp(dec, payload, dec_cb) == 0 && xchg == NULL,
          "H15H-15 verified CryptDecodeMessage ok=%d mtype=%lu inner=%lu cb=%lu gle=0x%lx",
          ok, (unsigned long)mtype, (unsigned long)inner, (unsigned long)dec_cb, (unsigned long)GetLastError());
    if (xchg) CertFreeCertificateContext(xchg);
    if (signer) CertFreeCertificateContext(signer);

    /* Case A2 (R1): SEH unwind out of pfnGetSignerCertificate must close hmsg before calling ver_sig */
    {
        CRYPT_VERIFY_MESSAGE_PARA vp_seh;
        memset(&vp_seh, 0, sizeof(vp_seh));
        vp_seh.cbSize = sizeof(vp_seh);
        vp_seh.dwMsgAndCertEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;
        vp_seh.pfnGetSignerCertificate = decode_msg_signer_seh_cb;
        struct dec_msg_seh_arg darg = { &vp_seh, signed_buf, signed_cb };
        struct seh_ctx sctx = { 0 };
        CHECK(seh_call(call_decode_msg_seh, &darg, &sctx) == 1 && sctx.code == 0xE0001515u,
              "H15H-15 SEH unwind out of pfnGetSignerCertificate code=0x%lx", (unsigned long)sctx.code);
    }

    /* Case B: unverified CMSG_SIGNED with non-CMSG_DATA inner OID (szOID_RSA_digestedData = CMSG_HASHED = 5) */
    CMSG_SIGNED_ENCODE_INFO sei;
    memset(&sei, 0, sizeof(sei));
    sei.cbSize = sizeof(sei);
    CERT_BLOB cb_cert = { cert->cbCertEncoded, cert->pbCertEncoded };
    sei.cCertEncoded = 1;
    sei.rgCertEncoded = &cb_cert;
    HCRYPTMSG hm = CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, CMSG_SIGNED, &sei,
                                        (LPSTR)"1.2.840.113549.1.7.5" /* szOID_RSA_digestedData */, NULL);
    CHECK(hm != NULL, "H15H-15 CryptMsgOpenToEncode non-DATA inner");
    if (hm) {
        static const BYTE inner_bytes[] = { 0x30, 0x00 };
        CHECK(CryptMsgUpdate(hm, inner_bytes, sizeof(inner_bytes), TRUE), "H15H-15 update inner");
        BYTE enc2[4096];
        DWORD enc2_cb = sizeof(enc2);
        CHECK(CryptMsgGetParam(hm, CMSG_CONTENT_PARAM, 0, enc2, &enc2_cb), "H15H-15 get encoded");
        CryptMsgClose(hm);

        DWORD mtype2 = 0, inner2 = 99;
        BYTE dec2[256];
        DWORD dec2_cb = sizeof(dec2);
        ok = CryptDecodeMessage(CMSG_SIGNED_FLAG, NULL, NULL, 0, enc2, enc2_cb, 0,
                                &mtype2, &inner2, dec2, &dec2_cb, NULL, NULL);
        CHECK(ok && mtype2 == CMSG_SIGNED && inner2 == CMSG_HASHED,
              "H15H-15 unverified inner CMSG_HASHED ok=%d mtype=%lu inner=%lu gle=0x%lx",
              ok, (unsigned long)mtype2, (unsigned long)inner2, (unsigned long)GetLastError());
    }

    /* Case C: CMSG_ENVELOPED with pDecryptPara -> decrypts content and populates *ppXchgCert & *pdwInnerContentType */
    WCHAR env_cont[96];
    _snwprintf(env_cont, 96, L"titania_h15h15_kx_%lu", (unsigned long)GetCurrentProcessId());
    HCRYPTPROV env_hp = 0; HCRYPTKEY env_hk = 0;
    CryptAcquireContextW(&env_hp, env_cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
    if (CryptAcquireContextW(&env_hp, env_cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET | CRYPT_SILENT)) {
        if (CryptGenKey(env_hp, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &env_hk)) CryptDestroyKey(env_hk);
        CryptReleaseContext(env_hp, 0);
    }
    CRYPT_KEY_PROV_INFO env_kpi;
    memset(&env_kpi, 0, sizeof(env_kpi));
    env_kpi.pwszContainerName = env_cont;
    env_kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    env_kpi.dwProvType = PROV_RSA_AES;
    env_kpi.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT env_cert = CertCreateSelfSignCertificate(0, &cert->pCertInfo->Subject, 0, &env_kpi, NULL, NULL, NULL, NULL);
    CHECK(env_cert != NULL, "H15H-15 AT_KEYEXCHANGE cert");
    HCERTSTORE estore = env_cert ? CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL) : NULL;
    if (estore && env_cert) {
        CertAddCertificateContextToStore(estore, env_cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL);
        CRYPT_ENCRYPT_MESSAGE_PARA ep;
        memset(&ep, 0, sizeof(ep));
        ep.cbSize = sizeof(ep);
        ep.dwMsgEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;
        ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;
        BYTE env_buf[4096];
        DWORD env_cb = sizeof(env_buf);
        if (CryptEncryptMessage(&ep, 1, &env_cert, payload, sizeof(payload) - 1, env_buf, &env_cb)) {
            CRYPT_DECRYPT_MESSAGE_PARA dp;
            memset(&dp, 0, sizeof(dp));
            dp.cbSize = sizeof(dp);
            dp.dwMsgAndCertEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;
            dp.cCertStore = 1;
            dp.rghCertStore = &estore;
            DWORD mtype3 = 0, inner3 = 99;
            BYTE dec3[256];
            DWORD dec3_cb = sizeof(dec3);
            PCCERT_CONTEXT xchg3 = NULL;
            ok = CryptDecodeMessage(CMSG_ENVELOPED_FLAG, &dp, NULL, 0, env_buf, env_cb, 0,
                                    &mtype3, &inner3, dec3, &dec3_cb, &xchg3, NULL);
            CHECK(ok && mtype3 == CMSG_ENVELOPED && inner3 == CMSG_DATA &&
                  dec3_cb == sizeof(payload) - 1 && memcmp(dec3, payload, dec3_cb) == 0 && xchg3 != NULL,
                  "H15H-15 CMSG_ENVELOPED CryptDecodeMessage ok=%d mtype=%lu inner=%lu cb=%lu xchg=%p gle=0x%lx",
                  ok, (unsigned long)mtype3, (unsigned long)inner3, (unsigned long)dec3_cb, (void *)xchg3, (unsigned long)GetLastError());
            if (xchg3) CertFreeCertificateContext(xchg3);
        }
        CertCloseStore(estore, 0);
    }
    if (env_cert) CertFreeCertificateContext(env_cert);
    CryptAcquireContextW(&env_hp, env_cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
}

/* ==================================================================
 * 6. H15H-16 & H15H-23 (crypt_cert.cpp)
 * ================================================================== */
static void test_h15h_16_and_23_crypt_cert(PCCERT_CONTEXT cert_no_eku, PCCERT_CONTEXT cert_with_eku, PCCERT_CONTEXT cert_corrupt_eku)
{
    /* H15H-16: CertIsRDNAttrsInCertificateName UTF-16LE case-insensitive */
    static const WCHAR cn_orig[]      = { 0x4E2D, 0x00C4, 0 }; /* 中Ä */
    static const WCHAR cn_diff_cjk[]  = { 0x6E2D, 0x00C4, 0 }; /* 渭Ä (high byte 0x4E vs 0x6E = 'N' vs 'n') */
    static const WCHAR cn_lower_lat[] = { 0x4E2D, 0x00E4, 0 }; /* 中ä */

    CERT_RDN_ATTR attr_enc;
    memset(&attr_enc, 0, sizeof(attr_enc));
    attr_enc.pszObjId = (LPSTR)szOID_COMMON_NAME;
    attr_enc.dwValueType = CERT_RDN_UTF8_STRING;
    attr_enc.Value.pbData = (BYTE *)cn_orig;
    attr_enc.Value.cbData = 4;
    CERT_RDN rdn_enc = { 1, &attr_enc };
    CERT_NAME_INFO ni = { 1, &rdn_enc };
    BYTE name_der[128];
    DWORD name_cb = sizeof(name_der);
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_UNICODE_NAME, &ni, name_der, &name_cb),
          "H15H-16 encode X509_UNICODE_NAME");
    CERT_NAME_BLOB name_blob = { name_cb, name_der };

    CERT_RDN_ATTR q1 = { (LPSTR)szOID_COMMON_NAME, 0, { 4, (BYTE *)cn_diff_cjk } };
    CERT_RDN r1 = { 1, &q1 };
    BOOL m1 = CertIsRDNAttrsInCertificateName(X509_ASN_ENCODING,
                  CERT_UNICODE_IS_RDN_ATTRS_FLAG | CERT_CASE_INSENSITIVE_IS_RDN_ATTRS_FLAG,
                  &name_blob, &r1);
    CHECK(!m1 && GetLastError() == (DWORD)CRYPT_E_NO_MATCH,
          "H15H-16 distinct CJK U+4E2D vs U+6E2D falsely matched! m1=%d gle=0x%lx",
          m1, (unsigned long)GetLastError());

    CERT_RDN_ATTR q2 = { (LPSTR)szOID_COMMON_NAME, 0, { 4, (BYTE *)cn_lower_lat } };
    CERT_RDN r2 = { 1, &q2 };
    BOOL m2 = CertIsRDNAttrsInCertificateName(X509_ASN_ENCODING,
                  CERT_UNICODE_IS_RDN_ATTRS_FLAG | CERT_CASE_INSENSITIVE_IS_RDN_ATTRS_FLAG,
                  &name_blob, &r2);
    CHECK(m2, "H15H-16 Unicode case-fold U+00C4 vs U+00E4 failed gle=0x%lx", (unsigned long)GetLastError());

    /* H15H-23: CertGetValidUsages must fail on NULL/corrupt cert */
    int cnt = 0;
    DWORD ulen = 0;
    PCCERT_CONTEXT bad_arr[1] = { NULL };
    CHECK(!CertGetValidUsages(1, bad_arr, &cnt, NULL, &ulen),
          "H15H-23 CertGetValidUsages(NULL cert) unexpectedly succeeded cnt=%d", cnt);

    if (cert_corrupt_eku) {
        PCCERT_CONTEXT corrupt_arr[1] = { cert_corrupt_eku };
        cnt = 0; ulen = 0;
        CHECK(!CertGetValidUsages(1, corrupt_arr, &cnt, NULL, &ulen),
              "H15H-23 CertGetValidUsages(corrupt EKU) unexpectedly succeeded cnt=%d", cnt);
    }

    if (cert_no_eku) {
        PCCERT_CONTEXT ok_arr[1] = { cert_no_eku };
        cnt = 0; ulen = 0;
        CHECK(CertGetValidUsages(1, ok_arr, &cnt, NULL, &ulen) && cnt == -1,
              "H15H-23 valid cert without EKU should return -1 (got %d)", cnt);
    }
    if (cert_with_eku) {
        PCCERT_CONTEXT eku_arr[1] = { cert_with_eku };
        cnt = 0; ulen = 0;
        CHECK(CertGetValidUsages(1, eku_arr, &cnt, NULL, &ulen) && cnt == 1,
              "H15H-23 valid cert with EKU should return 1 (got %d)", cnt);
    }
}

/* ==================================================================
 * 7. H15H-17, H15H-18, H15H-19 (wintrust_cat.cpp)
 * ================================================================== */
static BOOL write_file_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(h, data, len, &w, NULL) && w == len;
    CloseHandle(h);
    return ok;
}

static void WINAPI cdf_err_raise_cb(DWORD area, DWORD code, WCHAR *line)
{
    (void)area; (void)code; (void)line;
    RaiseException(0xE0001519u, 0, 0, NULL);
}

typedef LPWSTR (WINAPI *pfn_CryptCATCDFEnumMembersByCDFTagEx)(CRYPTCATCDF *, LPWSTR, PFN_CDF_PARSE_ERROR_CALLBACK, CRYPTCATMEMBER **, BOOL, LPVOID);
typedef CRYPTCATATTRIBUTE *(WINAPI *pfn_CryptCATCDFEnumAttributes)(CRYPTCATCDF *, CRYPTCATMEMBER *, CRYPTCATATTRIBUTE *, PFN_CDF_PARSE_ERROR_CALLBACK);
static pfn_CryptCATCDFEnumMembersByCDFTagEx g_pfn_cdf_enum_tag = NULL;
static pfn_CryptCATCDFEnumAttributes        g_pfn_cdf_enum_attrs = NULL;

struct cdf_cat_attr_arg { CRYPTCATCDF *cdf; };
static void call_cdf_enum_cat_attrs(void *p)
{
    struct cdf_cat_attr_arg *a = (struct cdf_cat_attr_arg *)p;
    CryptCATCDFEnumCatAttributes(a->cdf, NULL, cdf_err_raise_cb);
}

struct cdf_mem_attr_arg { CRYPTCATCDF *cdf; CRYPTCATMEMBER *mem; };
static void call_cdf_enum_mem_attrs(void *p)
{
    struct cdf_mem_attr_arg *a = (struct cdf_mem_attr_arg *)p;
    g_pfn_cdf_enum_attrs(a->cdf, a->mem, NULL, cdf_err_raise_cb);
}

static void test_h15h_17_18_19_wintrust(void)
{
    HMODULE hwt = LoadLibraryA("wintrust.dll");
    CHECK(hwt != NULL, "LoadLibrary(wintrust.dll)");
    if (!hwt) return;
    g_pfn_cdf_enum_tag = (pfn_CryptCATCDFEnumMembersByCDFTagEx)(void *)GetProcAddress(hwt, "CryptCATCDFEnumMembersByCDFTagEx");
    g_pfn_cdf_enum_attrs = (pfn_CryptCATCDFEnumAttributes)(void *)GetProcAddress(hwt, "CryptCATCDFEnumAttributes");
    CHECK(g_pfn_cdf_enum_tag && g_pfn_cdf_enum_attrs, "wintrust CDF exports");
    if (!g_pfn_cdf_enum_tag || !g_pfn_cdf_enum_attrs) return;

    WCHAR tdir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tdir);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW");
    if (!n) return;

    WCHAR f1[MAX_PATH], cdf2[MAX_PATH], cat2[MAX_PATH];
    swprintf(f1,   MAX_PATH, L"%ls\\h15h19_f1.bin", tdir);
    swprintf(cdf2, MAX_PATH, L"%ls\\h15h19.cdf",    tdir);
    swprintf(cat2, MAX_PATH, L"%ls\\h15h19.cat",    tdir);

    CHECK(write_file_bytes(f1, "payload-one-h15h19", 18), "write f1");

    char tdir_a[MAX_PATH];
    DWORD na = GetTempPathA(MAX_PATH, tdir_a);
    CHECK(na > 0 && na < MAX_PATH - 64, "GetTempPathA");
    if (!na) return;
    while (na > 1 && (tdir_a[na - 1] == '\\' || tdir_a[na - 1] == '/')) tdir_a[--na] = 0;

    /* H15H-19: SEH unwind in CryptCATCDFEnumCatAttributes & CryptCATCDFEnumAttributes */
    char cdf2_txt[1024];
    snprintf(cdf2_txt, sizeof(cdf2_txt),
        "[CatalogHeader]\r\n"
        "Name=h15h19.cat\r\n"
        "ResultDir=%s\r\n"
        "CATATTR1=malformed_no_colons\r\n"
        "CATATTR2=0x10010001:ValidCatAttr:OK\r\n"
        "[CatalogFiles]\r\n"
        "m1=h15h19_f1.bin\r\n"
        "m1ATTR1=malformed_no_colons\r\n"
        "m1ATTR2=0x10010001:ValidMemAttr:OK\r\n", tdir_a);
    CHECK(write_file_bytes(cdf2, cdf2_txt, (DWORD)strlen(cdf2_txt)), "write cdf2");

    CRYPTCATCDF *c2 = CryptCATCDFOpen(cdf2, NULL);
    CHECK(c2 != NULL, "H15H-19 CryptCATCDFOpen");
    if (c2) {
        struct cdf_cat_attr_arg ca = { c2 };
        struct seh_ctx sctx = { 0 };
        CHECK(seh_call(call_cdf_enum_cat_attrs, &ca, &sctx) == 1 && sctx.code == 0xE0001519u,
              "H15H-19 EnumCatAttributes SEH code=0x%lx", (unsigned long)sctx.code);
        /* Subsequent call still yields the next valid attribute */
        CRYPTCATATTRIBUTE *cat_a = CryptCATCDFEnumCatAttributes(c2, NULL, NULL);
        CHECK(cat_a != NULL && cat_a->pwszReferenceTag && wcscmp(cat_a->pwszReferenceTag, L"ValidCatAttr") == 0,
              "H15H-19 EnumCatAttributes post-SEH next attr");

        CRYPTCATMEMBER *m1 = NULL;
        WCHAR *t1 = g_pfn_cdf_enum_tag(c2, NULL, NULL, &m1, FALSE, NULL);
        CHECK(t1 != NULL && m1 != NULL, "H15H-19 enum m1");
        if (m1) {
            struct cdf_mem_attr_arg ma = { c2, m1 };
            memset(&sctx, 0, sizeof(sctx));
            CHECK(seh_call(call_cdf_enum_mem_attrs, &ma, &sctx) == 1 && sctx.code == 0xE0001519u,
                  "H15H-19 EnumAttributes SEH code=0x%lx", (unsigned long)sctx.code);
            CRYPTCATATTRIBUTE *mem_a = g_pfn_cdf_enum_attrs(c2, m1, NULL, NULL);
            CHECK(mem_a != NULL && mem_a->pwszReferenceTag && wcscmp(mem_a->pwszReferenceTag, L"ValidMemAttr") == 0,
                  "H15H-19 EnumAttributes post-SEH next attr");
        }
        CryptCATCDFClose(c2);
    }

    DeleteFileW(f1); DeleteFileW(cdf2); DeleteFileW(cat2);

    /* H15H-18: WVTAsn1SpcSpAgencyInfoDecode ASCII SpcString (0x81) & Encode/Decode [0]/[2]/[3] */
    /* A: ASCII (0x81) odd-length "Hello" */
    static const BYTE ascii_odd_der[] = {
        0x30, 0x09,
        0xA1, 0x07,
        0x81, 0x05, 'H', 'e', 'l', 'l', 'o'
    };
    BYTE dec_buf[512];
    DWORD dec_cb = sizeof(dec_buf);
    BOOL ok = CryptDecodeObject(X509_ASN_ENCODING, SPC_SP_AGENCY_INFO_STRUCT,
                                ascii_odd_der, sizeof(ascii_odd_der), 0, dec_buf, &dec_cb);
    CHECK(ok, "H15H-18 decode ASCII odd SpcString gle=0x%lx", (unsigned long)GetLastError());
    if (ok) {
        SPC_SP_AGENCY_INFO *ai = (SPC_SP_AGENCY_INFO *)dec_buf;
        CHECK(ai->pwszPolicyDisplayText && wcscmp(ai->pwszPolicyDisplayText, L"Hello") == 0,
              "H15H-18 ASCII odd text mismatch");
    }

    /* B: ASCII (0x81) even-length "ABCD" */
    static const BYTE ascii_even_der[] = {
        0x30, 0x08,
        0xA1, 0x06,
        0x81, 0x04, 'A', 'B', 'C', 'D'
    };
    dec_cb = sizeof(dec_buf);
    ok = CryptDecodeObject(X509_ASN_ENCODING, SPC_SP_AGENCY_INFO_STRUCT,
                           ascii_even_der, sizeof(ascii_even_der), 0, dec_buf, &dec_cb);
    CHECK(ok, "H15H-18 decode ASCII even SpcString gle=0x%lx", (unsigned long)GetLastError());
    if (ok) {
        SPC_SP_AGENCY_INFO *ai = (SPC_SP_AGENCY_INFO *)dec_buf;
        CHECK(ai->pwszPolicyDisplayText && wcscmp(ai->pwszPolicyDisplayText, L"ABCD") == 0,
              "H15H-18 ASCII even text mojibake");
    }

    /* C: Full round-trip of [0] pPolicyInformation, [1] pwszPolicyDisplayText, [2] pLogoImage, [3] pLogoLink */
    SPC_LINK pol_link, img_link, logo_link;
    memset(&pol_link, 0, sizeof(pol_link));
    memset(&img_link, 0, sizeof(img_link));
    memset(&logo_link, 0, sizeof(logo_link));
    pol_link.dwLinkChoice = SPC_URL_LINK_CHOICE;
    pol_link.pwszUrl = (LPWSTR)L"https://policy.example/info";
    img_link.dwLinkChoice = SPC_FILE_LINK_CHOICE;
    img_link.pwszFile = (LPWSTR)L"logo.bmp";
    logo_link.dwLinkChoice = SPC_URL_LINK_CHOICE;
    logo_link.pwszUrl = (LPWSTR)L"https://logo.example/";

    static BYTE bmp_data[] = { 0x42, 0x4D, 0x01, 0x02 };
    static BYTE gif_data[] = { 0x47, 0x49, 0x46, 0x38, 0x39, 0x61 };
    SPC_IMAGE img;
    memset(&img, 0, sizeof(img));
    img.pImageLink = &img_link;
    img.Bitmap.cbData = sizeof(bmp_data);
    img.Bitmap.pbData = bmp_data;
    img.GifFile.cbData = sizeof(gif_data);
    img.GifFile.pbData = gif_data;

    SPC_SP_AGENCY_INFO in_ai;
    in_ai.pPolicyInformation = &pol_link;
    in_ai.pwszPolicyDisplayText = (LPWSTR)L"Policy Display";
    in_ai.pLogoImage = &img;
    in_ai.pLogoLink = &logo_link;

    BYTE enc_ai[512];
    DWORD enc_cb = sizeof(enc_ai);
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, SPC_SP_AGENCY_INFO_STRUCT, &in_ai, enc_ai, &enc_cb),
          "H15H-18 encode full SPC_SP_AGENCY_INFO gle=0x%lx", (unsigned long)GetLastError());
    dec_cb = sizeof(dec_buf);
    ok = CryptDecodeObject(X509_ASN_ENCODING, SPC_SP_AGENCY_INFO_STRUCT, enc_ai, enc_cb, 0, dec_buf, &dec_cb);
    CHECK(ok, "H15H-18 decode full SPC_SP_AGENCY_INFO gle=0x%lx", (unsigned long)GetLastError());
    if (ok) {
        SPC_SP_AGENCY_INFO *out_ai = (SPC_SP_AGENCY_INFO *)dec_buf;
        CHECK(out_ai->pPolicyInformation &&
              out_ai->pPolicyInformation->dwLinkChoice == SPC_URL_LINK_CHOICE &&
              wcscmp(out_ai->pPolicyInformation->pwszUrl, L"https://policy.example/info") == 0,
              "H15H-18 [0] pPolicyInformation lost/corrupt");
        CHECK(out_ai->pwszPolicyDisplayText &&
              wcscmp(out_ai->pwszPolicyDisplayText, L"Policy Display") == 0,
              "H15H-18 [1] pwszPolicyDisplayText lost/corrupt");
        CHECK(out_ai->pLogoImage &&
              out_ai->pLogoImage->pImageLink &&
              out_ai->pLogoImage->pImageLink->dwLinkChoice == SPC_FILE_LINK_CHOICE &&
              wcscmp(out_ai->pLogoImage->pImageLink->pwszFile, L"logo.bmp") == 0 &&
              out_ai->pLogoImage->Bitmap.cbData == sizeof(bmp_data) &&
              memcmp(out_ai->pLogoImage->Bitmap.pbData, bmp_data, sizeof(bmp_data)) == 0 &&
              out_ai->pLogoImage->GifFile.cbData == sizeof(gif_data) &&
              memcmp(out_ai->pLogoImage->GifFile.pbData, gif_data, sizeof(gif_data)) == 0 &&
              out_ai->pLogoImage->Metafile.cbData == 0 &&
              out_ai->pLogoImage->EnhancedMetafile.cbData == 0,
              "H15H-18 [2] pLogoImage lost/corrupt");
        CHECK(out_ai->pLogoLink &&
              out_ai->pLogoLink->dwLinkChoice == SPC_URL_LINK_CHOICE &&
              wcscmp(out_ai->pLogoLink->pwszUrl, L"https://logo.example/") == 0,
              "H15H-18 [3] pLogoLink lost/corrupt");
    }
}

/* ==================================================================
 * 8. H15H-24 (crypt_asn1.cpp): UNIVERSAL string unpaired high surrogate
 * ================================================================== */
static void test_h15h_24_universal_surrogate(void)
{
    WCHAR unpaired[2] = { 0xD800, 0x0041 };
    CERT_NAME_VALUE nv;
    nv.dwValueType = CERT_RDN_UNIVERSAL_STRING;
    nv.Value.pbData = (BYTE *)unpaired;
    nv.Value.cbData = sizeof(unpaired);

    BYTE der[64];
    DWORD cb = sizeof(der);
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_UNICODE_NAME_VALUE, &nv, der, &cb),
          "H15H-24 encode unpaired UNIVERSAL gle=0x%lx", (unsigned long)GetLastError());
    /* Expected: tag 0x1C, len 0x08, 00 00 D8 00, 00 00 00 41 */
    static const BYTE want_unpaired[10] = { 0x1C, 0x08, 0x00, 0x00, 0xD8, 0x00, 0x00, 0x00, 0x00, 0x41 };
    CHECK(cb == sizeof(want_unpaired) && memcmp(der, want_unpaired, sizeof(want_unpaired)) == 0,
          "H15H-24 unpaired high surrogate underflow cb=%lu bytes=%02X %02X %02X %02X %02X %02X",
          (unsigned long)cb, der[0], der[1], der[2], der[3], der[4], der[5]);

    /* Valid surrogate pair U+1F600 (0xD83D 0xDE00) */
    WCHAR paired[2] = { 0xD83D, 0xDE00 };
    nv.Value.pbData = (BYTE *)paired;
    nv.Value.cbData = sizeof(paired);
    cb = sizeof(der);
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_UNICODE_NAME_VALUE, &nv, der, &cb),
          "H15H-24 encode paired UNIVERSAL");
    static const BYTE want_paired[6] = { 0x1C, 0x04, 0x00, 0x01, 0xF6, 0x00 };
    CHECK(cb == sizeof(want_paired) && memcmp(der, want_paired, sizeof(want_paired)) == 0,
          "H15H-24 valid surrogate pair mismatch cb=%lu", (unsigned long)cb);
}

/* ==================================================================
 * 9. H15H-25 (cryptui.cpp): CryptUIWizImport ALLOW_CERT/CRL/CTL for files
 * ================================================================== */
typedef struct {
    DWORD dwSize;
    DWORD dwSubjectChoice;
    union {
        LPCWSTR        pwszFileName;
        PCCERT_CONTEXT pCertContext;
        PCCTL_CONTEXT  pCTLContext;
        PCCRL_CONTEXT  pCRLContext;
        HCERTSTORE     hCertStore;
    };
    DWORD dwFlags;
    LPCWSTR pwszPassword;
} T_CRYPTUI_IMPORT_SRC;

typedef BOOL (WINAPI *pfn_CryptUIWizImport)(DWORD, HWND, LPCWSTR, const T_CRYPTUI_IMPORT_SRC *, HCERTSTORE);

static void test_h15h_25_cryptui_import_allow(PCCERT_CONTEXT cert)
{
    HMODULE hui = LoadLibraryA("cryptui.dll");
    CHECK(hui != NULL, "LoadLibrary(cryptui.dll)");
    if (!hui) return;
    pfn_CryptUIWizImport pImp = (pfn_CryptUIWizImport)(void *)GetProcAddress(hui, "CryptUIWizImport");
    CHECK(pImp != NULL, "GetProcAddress(CryptUIWizImport)");
    if (!pImp) return;

    WCHAR tdir[MAX_PATH], cer_path[MAX_PATH], crl_path[MAX_PATH], ctl_path[MAX_PATH], pfx_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tdir);
    if (!n) return;
    swprintf(cer_path, MAX_PATH, L"%ls\\h15h25.cer", tdir);
    swprintf(crl_path, MAX_PATH, L"%ls\\h15h25.crl", tdir);
    swprintf(ctl_path, MAX_PATH, L"%ls\\h15h25.ctl", tdir);
    swprintf(pfx_path, MAX_PATH, L"%ls\\h15h25.pfx", tdir);

    CHECK(write_file_bytes(cer_path, cert->pbCertEncoded, cert->cbCertEncoded), "H15H-25 write .cer");

    /* Minimal valid X.509 v1 DER CRL (sha256WithRSAEncryption, CN=CRL, 260101000000Z) */
    static const BYTE minimal_crl_der[] = {
        0x30, 0x46,
          0x30, 0x2E,
            0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
            0x30, 0x0E, 0x31, 0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x03, 'C', 'R', 'L',
            0x17, 0x0D, '2','6','0','1','0','1','0','0','0','0','0','0','Z',
          0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
          0x03, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04
    };
    PCCRL_CONTEXT chk_crl = CertCreateCRLContext(X509_ASN_ENCODING, minimal_crl_der, sizeof(minimal_crl_der));
    BOOL crl_ready = (chk_crl != NULL) && write_file_bytes(crl_path, minimal_crl_der, sizeof(minimal_crl_der));
    if (chk_crl) CertFreeCRLContext(chk_crl);
    CHECK(crl_ready, "H15H-25 write .crl");

    /* Build minimal DER CTL via CryptMsgEncodeAndSignCTL (R1: must not be shadowed by CryptQueryObject ct==8) */
    BOOL ctl_ready = FALSE;
    {
        static BYTE ctl_hash[20] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 };
        CTL_ENTRY ent;
        memset(&ent, 0, sizeof(ent));
        ent.SubjectIdentifier.cbData = sizeof(ctl_hash);
        ent.SubjectIdentifier.pbData = ctl_hash;
        LPSTR usage_oid = (LPSTR)szOID_PKIX_KP_SERVER_AUTH;
        CTL_INFO ci;
        memset(&ci, 0, sizeof(ci));
        ci.dwVersion = CTL_V1;
        ci.SubjectUsage.cUsageIdentifier = 1;
        ci.SubjectUsage.rgpszUsageIdentifier = &usage_oid;
        GetSystemTimeAsFileTime(&ci.ThisUpdate);
        ci.SubjectAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
        ci.cCTLEntry = 1;
        ci.rgCTLEntry = &ent;
        CMSG_SIGNED_ENCODE_INFO sei;
        memset(&sei, 0, sizeof(sei));
        sei.cbSize = sizeof(sei);
        CERT_BLOB cb_c = { cert->cbCertEncoded, cert->pbCertEncoded };
        sei.cCertEncoded = 1;
        sei.rgCertEncoded = &cb_c;
        BYTE ctl_der[4096];
        DWORD ctl_cb = sizeof(ctl_der);
        if (CryptMsgEncodeAndSignCTL(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, &ci, &sei, 0, ctl_der, &ctl_cb)) {
            PCCTL_CONTEXT chk_ctl = CertCreateCTLContext(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, ctl_der, ctl_cb);
            ctl_ready = (chk_ctl != NULL) && write_file_bytes(ctl_path, ctl_der, ctl_cb);
            if (chk_ctl) CertFreeCTLContext(chk_ctl);
        }
    }
    CHECK(ctl_ready, "H15H-25 write .ctl");

    /* Build PFX containing cert */
    BOOL pfx_ready = FALSE;
    HCERTSTORE src_pfx = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    if (src_pfx) {
        CertAddCertificateContextToStore(src_pfx, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL);
        CRYPT_DATA_BLOB pfx_blob = { 0, NULL };
        if (PFXExportCertStoreEx(src_pfx, &pfx_blob, L"pw", NULL, 0) && pfx_blob.cbData > 0) {
            pfx_blob.pbData = (BYTE *)malloc(pfx_blob.cbData);
            if (pfx_blob.pbData && PFXExportCertStoreEx(src_pfx, &pfx_blob, L"pw", NULL, 0))
                pfx_ready = write_file_bytes(pfx_path, pfx_blob.pbData, pfx_blob.cbData);
            free(pfx_blob.pbData);
        }
        CertCloseStore(src_pfx, 0);
    }
    CHECK(pfx_ready, "H15H-25 write .pfx");

    HCERTSTORE dst = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(dst != NULL, "H15H-25 open dst store");
    if (dst) {
        T_CRYPTUI_IMPORT_SRC src;
        memset(&src, 0, sizeof(src));
        src.dwSize = sizeof(src);
        src.dwSubjectChoice = 1 /* CRYPTUI_WIZ_IMPORT_SUBJECT_FILE */;

        /* .cer with ALLOW_CRL only -> must FAIL and import 0 certs */
        src.pwszFileName = cer_path;
        CHECK(!pImp(1 /* NO_UI */ | 0x00040000u /* ALLOW_CRL */, NULL, NULL, &src, dst),
              "H15H-25 .cer with ALLOW_CRL only should fail");
        CHECK(CertEnumCertificatesInStore(dst, NULL) == NULL, "H15H-25 .cer leaked into dst");

        /* .cer with ALLOW_CERT -> must SUCCEED */
        CHECK(pImp(1 | 0x00020000u /* ALLOW_CERT */, NULL, NULL, &src, dst),
              "H15H-25 .cer with ALLOW_CERT failed gle=0x%lx", (unsigned long)GetLastError());
        PCCERT_CONTEXT got_c = CertEnumCertificatesInStore(dst, NULL);
        CHECK(got_c != NULL, "H15H-25 .cer not imported");
        if (got_c) CertFreeCertificateContext(got_c);

        /* .crl with ALLOW_CERT only -> must FAIL and import 0 CRLs */
        if (crl_ready) {
            src.pwszFileName = crl_path;
            CHECK(!pImp(1 | 0x00020000u /* ALLOW_CERT */, NULL, NULL, &src, dst),
                  "H15H-25 .crl with ALLOW_CERT only should fail");
            CHECK(CertEnumCRLsInStore(dst, NULL) == NULL, "H15H-25 .crl leaked into dst");

            CHECK(pImp(1 | 0x00040000u /* ALLOW_CRL */, NULL, NULL, &src, dst),
                  "H15H-25 .crl with ALLOW_CRL failed gle=0x%lx", (unsigned long)GetLastError());
            PCCRL_CONTEXT got_crl = CertEnumCRLsInStore(dst, NULL);
            CHECK(got_crl != NULL, "H15H-25 .crl not imported");
            if (got_crl) CertFreeCRLContext(got_crl);
        }

        /* .ctl with ALLOW_CERT only -> must FAIL and import 0 CTLs; with ALLOW_CTL -> must SUCCEED */
        if (ctl_ready) {
            src.pwszFileName = ctl_path;
            CHECK(!pImp(1 | 0x00020000u /* ALLOW_CERT */, NULL, NULL, &src, dst),
                  "H15H-25 .ctl with ALLOW_CERT only should fail");
            CHECK(CertEnumCTLsInStore(dst, NULL) == NULL, "H15H-25 .ctl leaked into dst");

            CHECK(pImp(1 | 0x00080000u /* ALLOW_CTL */, NULL, NULL, &src, dst),
                  "H15H-25 .ctl with ALLOW_CTL failed gle=0x%lx", (unsigned long)GetLastError());
            PCCTL_CONTEXT got_ctl = CertEnumCTLsInStore(dst, NULL);
            CHECK(got_ctl != NULL, "H15H-25 .ctl not imported");
            if (got_ctl) CertFreeCTLContext(got_ctl);
        }

        /* .pfx (contains cert) with ALLOW_CRL only -> must FAIL */
        if (pfx_ready) {
            HCERTSTORE dst2 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
            if (dst2) {
                src.pwszFileName = pfx_path;
                src.pwszPassword = L"pw";
                CHECK(!pImp(1 | 0x00040000u /* ALLOW_CRL */, NULL, NULL, &src, dst2),
                      "H15H-25 .pfx with ALLOW_CRL only should fail");
                CHECK(CertEnumCertificatesInStore(dst2, NULL) == NULL, "H15H-25 .pfx cert leaked into dst2");
                CertCloseStore(dst2, 0);
            }
        }
        CertCloseStore(dst, 0);
    }
    DeleteFileW(cer_path); DeleteFileW(crl_path); DeleteFileW(ctl_path); DeleteFileW(pfx_path);
}

/* ==================================================================
 * 10. H15H-4 (crypt_chain.cpp): CertVerifyCertificateChainPolicy EV empty chain & bad guest chain
 * ================================================================== */
struct chain_toctou_ctx {
    volatile LONG stop;
    CERT_CHAIN_CONTEXT *chain;
    PCERT_SIMPLE_CHAIN *good_rgp;
    PCERT_SIMPLE_CHAIN *bad_rgp;
};
static DWORD WINAPI chain_toctou_mutator(void *p)
{
    struct chain_toctou_ctx *ctx = (struct chain_toctou_ctx *)p;
    DWORD iter = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ctx->chain->rgpChain = (iter & 1u) ? ctx->bad_rgp : ctx->good_rgp;
        iter++;
    }
    ctx->chain->rgpChain = ctx->good_rgp;
    return 0;
}

static void test_h15h_4_chain_policy_ev_and_probe(PCCERT_CONTEXT cert)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc NOACCESS");

    /* Case A: EV policy with empty CERT_CHAIN_CONTEXT (cChain == 0) must not crash */
    CERT_CHAIN_CONTEXT empty;
    memset(&empty, 0, sizeof(empty));
    empty.cbSize = sizeof(empty);
    CERT_CHAIN_POLICY_PARA para;
    memset(&para, 0, sizeof(para));
    para.cbSize = sizeof(para);
    CERT_CHAIN_POLICY_STATUS st;
    memset(&st, 0, sizeof(st));
    st.cbSize = sizeof(st);

    CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_EV, &empty, &para, &st) &&
          st.dwError == (DWORD)CERT_E_CHAINING,
          "H15H-4 EV empty chain dwError=0x%lx gle=0x%lx",
          (unsigned long)st.dwError, (unsigned long)GetLastError());

    /* Case B: EV policy with cChain == 1, cElement == 0 */
    CERT_SIMPLE_CHAIN sc;
    memset(&sc, 0, sizeof(sc));
    sc.cbSize = sizeof(sc);
    PCERT_SIMPLE_CHAIN scp = &sc;
    CERT_CHAIN_CONTEXT empty_el = empty;
    empty_el.cChain = 1;
    empty_el.rgpChain = &scp;
    memset(&st, 0, sizeof(st));
    st.cbSize = sizeof(st);
    CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_EV, &empty_el, &para, &st) &&
          st.dwError == (DWORD)CERT_E_CHAINING,
          "H15H-4 EV cElement==0 dwError=0x%lx", (unsigned long)st.dwError);

    /* Case C: AUTHENTICODE policy with T_UNTRUSTED_ROOT & cChain == 0 (previously OOB c->rgpChain[-1]) */
    CERT_CHAIN_CONTEXT auth_empty = empty;
    auth_empty.TrustStatus.dwErrorStatus = CERT_TRUST_IS_UNTRUSTED_ROOT;
    memset(&st, 0, sizeof(st));
    st.cbSize = sizeof(st);
    CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_AUTHENTICODE, &auth_empty, &para, &st) &&
          st.dwError == (DWORD)CERT_E_UNTRUSTEDROOT,
          "H15H-4 AUTHENTICODE empty chain dwError=0x%lx", (unsigned long)st.dwError);

    /* Case D: Malformed guest chain with rgpChain pointing to NOACCESS -> fail cleanly with E_INVALIDARG */
    if (noacc) {
        CERT_CHAIN_CONTEXT bad_chain = empty;
        bad_chain.cChain = 1;
        bad_chain.rgpChain = (PCERT_SIMPLE_CHAIN *)noacc;
        memset(&st, 0, sizeof(st));
        st.cbSize = sizeof(st);
        CHECK(!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_EV, &bad_chain, &para, &st) &&
              GetLastError() == (DWORD)E_INVALIDARG,
              "H15H-4 NOACCESS rgpChain gle=0x%lx", (unsigned long)GetLastError());

        /* Case E: Malformed element pointer pointing to NOACCESS */
        CERT_SIMPLE_CHAIN bad_sc = sc;
        bad_sc.cElement = 1;
        bad_sc.rgpElement = (PCERT_CHAIN_ELEMENT *)noacc;
        PCERT_SIMPLE_CHAIN bad_scp = &bad_sc;
        CERT_CHAIN_CONTEXT bad_chain2 = empty;
        bad_chain2.cChain = 1;
        bad_chain2.rgpChain = &bad_scp;
        CHECK(!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, &bad_chain2, &para, &st) &&
              GetLastError() == (DWORD)E_INVALIDARG,
              "H15H-4 NOACCESS rgpElement gle=0x%lx", (unsigned long)GetLastError());

        /* Case F (R1): Guest-constructed chain under SSL / EV / MICROSOFT_ROOT + concurrent TOCTOU mutation */
        if (cert) {
            CERT_CHAIN_ELEMENT el;
            memset(&el, 0, sizeof(el));
            el.cbSize = sizeof(el);
            el.pCertContext = cert;
            PCERT_CHAIN_ELEMENT elp = &el;
            CERT_SIMPLE_CHAIN gsc;
            memset(&gsc, 0, sizeof(gsc));
            gsc.cbSize = sizeof(gsc);
            gsc.cElement = 1;
            gsc.rgpElement = &elp;
            PCERT_SIMPLE_CHAIN gscp = &gsc;
            CERT_CHAIN_CONTEXT gchain = empty;
            gchain.cChain = 1;
            gchain.rgpChain = &gscp;

            /* SSL with matching & mismatching server name on guest-constructed chain */
            SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl_ex;
            memset(&ssl_ex, 0, sizeof(ssl_ex));
            ssl_ex.cbSize = sizeof(ssl_ex);
            ssl_ex.dwAuthType = AUTHTYPE_SERVER;
            ssl_ex.pwszServerName = (WCHAR *)L"H15H-NoEKU";
            CERT_CHAIN_POLICY_PARA ssl_p = para;
            ssl_p.pvExtraPolicyPara = &ssl_ex;
            memset(&st, 0, sizeof(st));
            st.cbSize = sizeof(st);
            CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, &gchain, &ssl_p, &st) && st.dwError == 0,
                  "H15H-4 guest chain SSL match dwError=0x%lx", (unsigned long)st.dwError);

            ssl_ex.pwszServerName = (WCHAR *)L"wrong.example.com";
            memset(&st, 0, sizeof(st));
            st.cbSize = sizeof(st);
            CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, &gchain, &ssl_p, &st) &&
                  st.dwError == (DWORD)CERT_E_CN_NO_MATCH,
                  "H15H-4 guest chain SSL mismatch dwError=0x%lx", (unsigned long)st.dwError);

            /* MICROSOFT_ROOT on guest-constructed chain */
            memset(&st, 0, sizeof(st));
            st.cbSize = sizeof(st);
            CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, &gchain, &para, &st) &&
                  st.dwError == (DWORD)CERT_E_UNTRUSTEDROOT,
                  "H15H-4 guest chain MS_ROOT dwError=0x%lx", (unsigned long)st.dwError);

            /* Concurrent TOCTOU mutation between valid rgpChain and NOACCESS rgpChain must never fault */
            struct chain_toctou_ctx tctx;
            tctx.stop = 0;
            tctx.chain = &gchain;
            tctx.good_rgp = &gscp;
            tctx.bad_rgp = (PCERT_SIMPLE_CHAIN *)noacc;
            HANDLE th = CreateThread(NULL, 0, chain_toctou_mutator, &tctx, 0, NULL);
            CHECK(th != NULL, "H15H-4 TOCTOU CreateThread");
            if (th) {
                for (int i = 0; i < 200; i++) {
                    memset(&st, 0, sizeof(st));
                    st.cbSize = sizeof(st);
                    CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_EV, &gchain, &para, &st);
                    CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, &gchain, &ssl_p, &st);
                }
                InterlockedExchange(&tctx.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
        }

        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

int main(void)
{
    PCCERT_CONTEXT cert_no_eku = make_self_cert("CN=H15H-NoEKU", NULL, FALSE);
    PCCERT_CONTEXT cert_with_eku = make_self_cert("CN=H15H-WithEKU", szOID_PKIX_KP_SERVER_AUTH, FALSE);
    PCCERT_CONTEXT cert_corrupt_eku = make_self_cert("CN=H15H-CorruptEKU", NULL, TRUE);
    CHECK(cert_no_eku != NULL && cert_with_eku != NULL && cert_corrupt_eku != NULL, "cert setup");

    test_h15h_2_and_13_msasn1();
    if (cert_no_eku) {
        test_h15h_15_crypt_decode_message(cert_no_eku);
        test_h15h_25_cryptui_import_allow(cert_no_eku);
    }
    test_h15h_12_ssl_expand_traffic_keys();
    test_h15h_14_enum_stop_false();
    test_h15h_16_and_23_crypt_cert(cert_no_eku, cert_with_eku, cert_corrupt_eku);
    test_h15h_17_18_19_wintrust();
    test_h15h_24_universal_surrogate();
    test_h15h_4_chain_policy_ev_and_probe(cert_no_eku);

    if (cert_no_eku) CertFreeCertificateContext(cert_no_eku);
    if (cert_with_eku) CertFreeCertificateContext(cert_with_eku);
    if (cert_corrupt_eku) CertFreeCertificateContext(cert_corrupt_eku);

    if (g_fails == 0) {
        printf("TEST_H15H_CRY_1440 OK\n");
        return 0;
    }
    printf("TEST_H15H_CRY_1440 FAILED (%ld failures)\n", (long)g_fails);
    return 1;
}
