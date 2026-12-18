/* LDAP ASN.1 BER, LDAP message decoder, RFC 4515 filter parser, and RFC 4514 DN parser
 * (src/wldap32.cpp). */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "wldap32.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    std::vector<uint8_t> copy(in.p, in.p + in.n);

    /* 1. Full LDAP BER message & result field parser */
    {
        MsgData md;
        parse_ldap_ber_message(copy, md);
        MsgData md2;
        parse_ldap_result_fields(copy.data(), copy.size(), md2);
    }

    /* 2. Low-level BER cursor (ber_init + peek/skip/first/next + ber_scanf) */
    if (!copy.empty()) {
        BERVAL_ bv{ (ULONG)copy.size(), (char *)copy.data() };
        BerElement_ *ber = tt_ber_init(&bv);
        if (ber) {
            ULONG len = 0;
            tt_ber_peek_tag(ber, &len);
            char *cookie = nullptr;
            ULONG t = tt_ber_first_element(ber, &len, &cookie);
            for (int i = 0; i < 32 && t != LBER_DEFAULT_VAL && t != LBER_ERROR_VAL; i++)
                t = tt_ber_next_element(ber, &len, cookie);
            tt_ber_free(ber, 1);
        }

        ber = tt_ber_init(&bv);
        if (ber) {
            int iv = 0, bv_i = 0;
            char *sv = nullptr;
            BERVAL_ *obv = nullptr;
            BERVAL_ out_bv{};
            char **vec = nullptr;
            BERVAL_ **bvec = nullptr;
            ULONG tag = 0;
            switch (mode & 3) {
            case 0:
                tt_ber_scanf(ber, "{iia}", &iv, &bv_i, &sv);
                break;
            case 1:
                tt_ber_scanf(ber, "{tO[v]}", &tag, &obv, &vec);
                break;
            case 2:
                tt_ber_scanf(ber, "{b{V}x}", &bv_i, &bvec);
                break;
            default:
                tt_ber_scanf(ber, "{eao}", &iv, &sv, &out_bv);
                break;
            }
            if (sv) tt_ldap_memfreeA(sv);
            if (out_bv.bv_val) tt_ldap_memfreeA(out_bv.bv_val);
            if (obv) tt_ber_bvfree(obv);
            if (vec) tt_ldap_value_freeA(vec);
            if (bvec) tt_ber_bvecfree(bvec);
            tt_ber_free(ber, 1);
        }
    }

    /* 3. RFC 4515 LDAP search filter parser/encoder & RFC 4514 DN parser & host:port parser */
    {
        std::string s((const char *)copy.data(), copy.size());
        std::vector<uint8_t> encoded;
        encode_ldap_filter(s, encoded);
        auto parts0 = split_dn_utf8(s, false);
        auto parts1 = split_dn_utf8(s, true);
        (void)parts0; (void)parts1;
        std::string host;
        ULONG port = 0;
        parse_host_port(s, 389, host, port);
        if (copy.size() <= 4096) {
            auto esc = escape_filter_bytes((const char *)copy.data(), (ULONG)copy.size());
            (void)esc;
        }
    }
    return 0;
}
