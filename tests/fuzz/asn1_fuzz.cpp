/* crypt32's ASN.1 coders (src/crypt_asn1.cpp). Byte 0 picks a structure type (every entry of the coder
 * table, by id or by OID), byte 1 the decode flags; the rest is DER. CryptDecodeObjectEx: size query,
 * a buffer of exactly that size, the alloc flag; then the decoded structure is encoded again and that
 * decoded once more. X509_NAME also goes through CertNameToStr in every format; CryptFormatObject
 * runs for every type. Byte 0 >= 0xF0: the rest is a UTF-16 string for CertStrToNameW. */
#include "fuzz_common.h"
#include "../../src/crypt_asn1.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

static const DWORD ENC = 0x10001;   /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return 0;
    uint8_t sel = data[0], fl = data[1];
    std::vector<BYTE> der(data + 2, data + size);
    DWORD n = (DWORD)der.size();
    if (sel >= 0xF0) {
        std::vector<WCHAR> w(n / 2 + 1);
        if (n >= 2) memcpy(w.data(), der.data(), n / 2 * 2);
        w[n / 2] = 0;
        static const DWORD types[] = { 1, 2, 3, 4, 0x10000000 | 3, 0x20000000 | 1, 0x40000000 | 2, 0x80000000 | 3 };
        DWORD type = types[sel & 7];
        DWORD len = 0; const WCHAR *err = nullptr;
        if (tt_CertStrToNameW(ENC, w.data(), type, nullptr, nullptr, &len, &err) && len && len < (1u << 20)) {
            std::vector<BYTE> out(len);
            if (tt_CertStrToNameW(ENC, w.data(), type, nullptr, out.data(), &len, &err)) {
                BLOB b = { len, out.data() };
                WCHAR s[512];
                tt_CertNameToStrW(ENC, &b, type, s, 512);
            }
        }
        return 0;
    }
    size_t ncoders = sizeof coders / sizeof coders[0], noids = sizeof oid_coders / sizeof oid_coders[0];
    size_t k = sel % (ncoders + noids);
    const char *type = k < ncoders ? (const char *)(uintptr_t)coders[k].id : oid_coders[k - ncoders].oid;
    if (k < ncoders && coders[k].oid && (sel & 0x80)) type = coders[k].oid;
    DWORD flags = (fl & 0x0F) | (fl & 0x10 ? 0x2000000 /* ENABLE_PUNYCODE */ : 0);
    DWORD need = 0;
    if (!tt_CryptDecodeObjectEx(ENC, type, der.data(), n, flags, nullptr, nullptr, &need)) return 0;
    BYTE *buf = (BYTE *)malloc(need ? need : 1);
    DWORD len = need;
    if (!tt_CryptDecodeObjectEx(ENC, type, der.data(), n, flags, nullptr, buf, &len) || len > need) abort();
    if (need) { DWORD shortl = need - 1; if (tt_CryptDecodeObjectEx(ENC, type, der.data(), n, flags, nullptr, buf, &shortl)) abort(); }
    BYTE *alloc = nullptr; DWORD alen = 0;
    if (tt_CryptDecodeObjectEx(ENC, type, der.data(), n, flags | 0x8000, nullptr, &alloc, &alen)) tt_heap_free(alloc);
    const coder *cd = find_coder(type);
    if (cd && cd->enc) {
        DWORD elen = 0;
        if (tt_CryptEncodeObjectEx(ENC, type, buf, 0, nullptr, nullptr, &elen) && elen && elen < (16u << 20)) {
            std::vector<BYTE> e(elen);
            if (tt_CryptEncodeObjectEx(ENC, type, buf, 0, nullptr, e.data(), &elen)) {
                DWORD n2 = 0;
                if (tt_CryptDecodeObjectEx(ENC, type, e.data(), elen, 0, nullptr, nullptr, &n2) && n2) {
                    std::vector<BYTE> b2(n2);
                    tt_CryptDecodeObjectEx(ENC, type, e.data(), elen, 0, nullptr, b2.data(), &n2);
                }
            }
        }
    }
    if (type == (const char *)7) {
        BLOB b = { n, der.data() };
        WCHAR s[256]; char a[256];
        static const DWORD fmts[] = { 1, 2, 3, 3 | 0x10000, 3 | 0x20000, 3 | 0x40000, 3 | 0x80000, 2 | 0x2000000 };
        for (DWORD f : fmts) {
            DWORD c = tt_CertNameToStrW(ENC, &b, f, nullptr, 0);
            if (c && c < (1u << 20)) { std::vector<WCHAR> o(c); tt_CertNameToStrW(ENC, &b, f, o.data(), c); if (c > 1) tt_CertNameToStrW(ENC, &b, f, o.data(), c - 1); }
            tt_CertNameToStrA(ENC, &b, f, a, sizeof a);
            tt_CertNameToStrW(ENC, &b, f, s, 256);
        }
    }
    if ((uintptr_t)type >> 16) {
        DWORD fl2 = 0;
        if (tt_CryptFormatObject(ENC, 0, fl & 1, nullptr, type, der.data(), n, nullptr, &fl2) && fl2 && fl2 < (1u << 20)) {
            std::vector<BYTE> o(fl2);
            tt_CryptFormatObject(ENC, 0, fl & 1, nullptr, type, der.data(), n, o.data(), &fl2);
        }
    }
    free(buf);
    return 0;
}
