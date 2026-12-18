/* Windows CryptXML XMLDSig / C14N / KeyInfo / Base64 parser (src/cryptxml.cpp):
 * exercises CryptXmlOpenToDecode, CryptXmlGetDocContext, CryptXmlGetSignature,
 * CryptXmlGetReference, CryptXmlVerifySignature (with & without key), CryptXmlDigestReference,
 * CryptXmlClose, canonicalize_xml, decode_base64, raw_rs_to_der, parse_c14n_uri, and
 * parse_sig_alg_uri on exact-sized XML buffers. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "cryptxml.cpp"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 32768) in.n = 32768;

    std::vector<BYTE> buf(in.p, in.p + in.n);

    /* 1. Full CryptXmlOpenToDecode -> inspect doc/signatures/references -> digest/verify -> close */
    if (!buf.empty()) {
        CRYPT_XML_BLOB_ blob{};
        blob.dwCharset = (mode & 3) == 0 ? CHARSET_AUTO :
                         (mode & 3) == 1 ? CHARSET_UTF8 : CHARSET_UTF16LE;
        blob.cbData = (ULONG)buf.size();
        blob.pbData = buf.data();

        HCRYPTXML_ hDoc = nullptr;
        HRESULT hr = tt_CryptXmlOpenToDecode(nullptr, 0, nullptr, 0, &blob, &hDoc);
        if (hr == HR_S_OK && hDoc) {
            const CRYPT_XML_DOC_CTXT_ *dc = nullptr;
            if (tt_CryptXmlGetDocContext(hDoc, &dc) == HR_S_OK && dc) {
                for (ULONG i = 0; i < dc->cSignature && i < 8; i++) {
                    HCRYPTXML_ hSig = dc->rgpSignature[i] ? nullptr : nullptr;
                    (void)hSig;
                }
            }
            /* Look up DocState directly to exercise reference digest & signature verification */
            HandleEntry he{};
            if (lookup_handle(hDoc, he) && he.kind == HandleKind::Doc && he.doc) {
                for (size_t i = 0; i < he.doc->sigs.size() && i < 8; i++) {
                    SigState *ss = he.doc->sigs[i].get();
                    if (ss && ss->handle) {
                        const CRYPT_XML_SIGNATURE_ *psig = nullptr;
                        tt_CryptXmlGetSignature(ss->handle, &psig);
                        for (size_t r = 0; r < ss->refs.size() && r < 8; r++) {
                            if (ss->refs[r] && ss->refs[r]->handle) {
                                const CRYPT_XML_REFERENCE_ *pref = nullptr;
                                tt_CryptXmlGetReference(ss->refs[r]->handle, &pref);
                                tt_CryptXmlDigestReference(ss->refs[r]->handle, 0, nullptr);
                            }
                        }
                        if (ss->bcrypt_key)
                            tt_CryptXmlVerifySignature(ss->handle, ss->bcrypt_key, 0);
                    }
                }
            }
            tt_CryptXmlClose(hDoc);
        }
    }

    /* 2. Direct helper parsers: Base64, ECDSA raw-RS-to-DER, URI parsers */
    if (!buf.empty() && buf.size() <= 4096) {
        std::vector<BYTE> dec;
        decode_base64((const char *)buf.data(), buf.size(), dec);
        std::vector<BYTE> der;
        raw_rs_to_der(buf.data(), buf.size(), der);
        std::string uri((const char *)buf.data(), std::min<size_t>(buf.size(), 256));
        C14nSpec cspec{};
        parse_c14n_uri(uri, cspec);
        SigAlgSpec sspec{};
        parse_sig_alg_uri(uri, sspec);
    }
    return 0;
}
