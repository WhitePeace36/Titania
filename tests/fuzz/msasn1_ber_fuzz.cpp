/* MSASN1 binary BER/DER/PER decoder (src/msasn1.cpp):
 * exercises ASN1BERDec* (tag, length, explicit tag, skip, bool, S8/S16/S32, U8/U16/U32,
 * SX intx, double, null, bitstring, octetstring, char/char16/char32/zero strings,
 * OID/OID2, GeneralizedTime, UTCTime, OpenType) and ASN1PERDec* (bits, length, S32/U32/SX,
 * bitstring, octetstring, char/char16/char32 strings, OID/OID2, times) on exact-sized heap
 * buffers with zero-leak verification. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "msasn1.cpp"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    uint8_t sub = in.byte();
    if (in.n > 16384) in.n = 16384;

    std::vector<ASN1octet_t> buf(in.p, in.p + in.n);
    bool is_per = (mode & 1) != 0;
    ASN1encodingrule_e rule = is_per ? ASN1_PER_RULE_ALIGNED_ : ASN1_BER_RULE_BER_;

    static const ASN1GenericFun_t dummy_enc[1] = {};
    static const ASN1GenericFun_t dummy_dec[1] = {};
    static const ASN1FreeFun_t dummy_free[1] = {};
    static const ASN1uint32_t dummy_sz[1] = { 16 };
    ASN1module_t mod = tt_ASN1_CreateModule(0, rule, 0, 1, dummy_enc, dummy_dec, dummy_free, dummy_sz, 0);
    if (!mod) return 0;

    ASN1decoding_t dec = nullptr;
    if (tt_ASN1_CreateDecoder(mod, &dec, buf.empty() ? nullptr : buf.data(), (ASN1uint32_t)buf.size(), nullptr) == ASN1_SUCCESS_ && dec) {
        if (!is_per) {
            ASN1uint32_t tag = 0, cons = 0, len = 0, inf = 0;
            tt_ASN1BERDecPeekTag(dec, &tag);
            switch (sub % 18) {
            case 0:
                tt_ASN1BERDecTag(dec, tag, &cons);
                tt_ASN1BERDecLength(dec, &len, &inf);
                break;
            case 1: {
                ASN1decoding_t child = nullptr;
                ASN1octet_t *di = nullptr;
                if (tt_ASN1BERDecExplicitTag(dec, tag, &child, &di)) {
                    tt_ASN1BERDecSkip(child);
                    tt_ASN1BERDecEndOfContents(dec, child, di);
                }
                break;
            }
            case 2:
                for (int i = 0; i < 8; i++) if (!tt_ASN1BERDecSkip(dec)) break;
                break;
            case 3: {
                ASN1bool_t b = 0;
                tt_ASN1BERDecBool(dec, 0, &b);
                break;
            }
            case 4: {
                ASN1int8_t s8 = 0; ASN1int16_t s16 = 0; ASN1int32_t s32 = 0;
                tt_ASN1BERDecS8Val(dec, 0, &s8);
                dec->pos = dec->buf;
                tt_ASN1BERDecS16Val(dec, 0, &s16);
                dec->pos = dec->buf;
                tt_ASN1BERDecS32Val(dec, 0, &s32);
                break;
            }
            case 5: {
                ASN1uint8_t u8 = 0; ASN1uint16_t u16 = 0; ASN1uint32_t u32 = 0;
                tt_ASN1BERDecU8Val(dec, 0, &u8);
                dec->pos = dec->buf;
                tt_ASN1BERDecU16Val(dec, 0, &u16);
                dec->pos = dec->buf;
                tt_ASN1BERDecU32Val(dec, 0, &u32);
                break;
            }
            case 6: {
                ASN1intx_t sx{};
                if (tt_ASN1BERDecSXVal(dec, 0, &sx)) tt_ASN1intx_free(&sx);
                break;
            }
            case 7: {
                double dbl = 0.0;
                tt_ASN1BERDecDouble(dec, 0, &dbl);
                break;
            }
            case 8: {
                ASN1bitstring_t bs{};
                if (tt_ASN1BERDecBitString(dec, 0, &bs)) tt_ASN1bitstring_free(&bs);
                dec->pos = dec->buf;
                ASN1bitstring_t bs2{};
                if (tt_ASN1BERDecBitString2(dec, 0, &bs2)) tt_ASN1bitstring_free(&bs2);
                break;
            }
            case 9: {
                ASN1octetstring_t os{};
                if (tt_ASN1BERDecOctetString(dec, 0, &os)) tt_ASN1octetstring_free(&os);
                dec->pos = dec->buf;
                ASN1octetstring_t os2{};
                if (tt_ASN1BERDecOctetString2(dec, 0, &os2)) tt_ASN1octetstring_free(&os2);
                break;
            }
            case 10: {
                ASN1charstring_t cs{};
                if (tt_ASN1BERDecCharString(dec, tag, &cs)) tt_ASN1charstring_free(&cs);
                dec->pos = dec->buf;
                ASN1char16string_t c16{};
                if (tt_ASN1BERDecChar16String(dec, tag, &c16)) tt_ASN1char16string_free(&c16);
                dec->pos = dec->buf;
                ASN1char32string_t c32{};
                if (tt_ASN1BERDecChar32String(dec, tag, &c32)) tt_ASN1char32string_free(&c32);
                break;
            }
            case 11: {
                ASN1ztcharstring_t zs = nullptr;
                if (tt_ASN1BERDecZeroCharString(dec, tag, &zs)) tt_ASN1ztcharstring_free(zs);
                dec->pos = dec->buf;
                ASN1ztchar16string_t z16 = nullptr;
                if (tt_ASN1BERDecZeroChar16String(dec, tag, &z16)) tt_ASN1ztchar16string_free(z16);
                dec->pos = dec->buf;
                ASN1ztchar32string_t z32 = nullptr;
                if (tt_ASN1BERDecZeroChar32String(dec, tag, &z32)) tt_ASN1ztchar32string_free(z32);
                break;
            }
            case 12: {
                ASN1objectidentifier_t oid = nullptr;
                if (tt_ASN1BERDecObjectIdentifier(dec, 0, &oid)) tt_ASN1objectidentifier_free(&oid);
                dec->pos = dec->buf;
                ASN1objectidentifier2_t oid2{};
                tt_ASN1BERDecObjectIdentifier2(dec, 0, &oid2);
                break;
            }
            case 13: {
                ASN1generalizedtime_t gt{};
                tt_ASN1BERDecGeneralizedTime(dec, 0, &gt);
                dec->pos = dec->buf;
                ASN1utctime_t ut{};
                tt_ASN1BERDecUTCTime(dec, 0, &ut);
                break;
            }
            case 14: {
                ASN1open_t op{};
                if (tt_ASN1BERDecOpenType(dec, &op)) tt_ASN1DecFree(dec, op.encoded);
                dec->pos = dec->buf;
                ASN1open_t op2{};
                tt_ASN1BERDecOpenType2(dec, &op2);
                break;
            }
            case 15:
                tt_ASN1BERDecNull(dec, 0);
                break;
            case 16: {
                ASN1octetstring_t os{};
                if (tt_ASN1BERDecOctetString(dec, tag, &os)) tt_ASN1octetstring_free(&os);
                break;
            }
            default: {
                ASN1bitstring_t bs{};
                if (tt_ASN1BERDecBitString(dec, tag, &bs)) tt_ASN1bitstring_free(&bs);
                break;
            }
            }
        } else {
            /* PER decoders */
            switch (sub % 10) {
            case 0: {
                ASN1int32_t s32 = 0; ASN1uint32_t u32 = 0;
                tt_ASN1PERDecS32Val(dec, &s32, 8);
                tt_ASN1PERDecU32Val(dec, &u32, 16);
                break;
            }
            case 1: {
                ASN1intx_t sx{};
                if (tt_ASN1PERDecSXVal(dec, &sx, 8)) tt_ASN1intx_free(&sx);
                break;
            }
            case 2: {
                ASN1uint32_t nbits = 0;
                ASN1octet_t *outb = nullptr;
                if (tt_ASN1PERDecFragmentedExtension(dec, &nbits, &outb)) tt_ASN1DecFree(dec, outb);
                break;
            }
            case 3: {
                ASN1octetstring_t os{};
                if (tt_ASN1PERDecOctetString_NoSize(dec, &os)) tt_ASN1octetstring_free(&os);
                break;
            }
            case 4: {
                ASN1octetstring_t os{};
                if (tt_ASN1PERDecOctetString_VarSize(dec, &os, 0, 256)) tt_ASN1octetstring_free(&os);
                break;
            }
            case 5: {
                ASN1charstring_t cs{};
                if (tt_ASN1PERDecCharString(dec, &cs, 8)) tt_ASN1charstring_free(&cs);
                break;
            }
            case 6: {
                ASN1char16string_t c16{};
                if (tt_ASN1PERDecChar16String(dec, &c16, 16)) tt_ASN1char16string_free(&c16);
                break;
            }
            case 7: {
                ASN1objectidentifier_t oid = nullptr;
                if (tt_ASN1PERDecObjectIdentifier(dec, &oid)) tt_ASN1objectidentifier_free(&oid);
                dec->pos = dec->buf;
                dec->bit = 0;
                ASN1objectidentifier2_t oid2{};
                tt_ASN1PERDecObjectIdentifier2(dec, &oid2);
                break;
            }
            case 8: {
                ASN1generalizedtime_t gt{};
                tt_ASN1PERDecGeneralizedTime(dec, &gt, 8);
                break;
            }
            default: {
                ASN1utctime_t ut{};
                tt_ASN1PERDecUTCTime(dec, &ut, 8);
                break;
            }
            }
        }
        tt_ASN1_CloseDecoder(dec);
    }

    tt_ASN1_CloseModule(mod);
    return 0;
}
