/*
 * bcryptprimitives.dll — CNG cryptographic primitives (CSPRNG ProcessPrng / ProcessPrngGuid
 * and primitive provider interface queries).
 */
#include "titania.h"
#include "com.h"
#include "util/random.h"
#include "util/try_alloc.h"

#include <cstring>
#include <vector>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
extern "C" NTSTATUS tt_bcp_get_interface(int kind, const WCHAR *alg, void **out);   /* src/crypto.cpp */

namespace {

constexpr NTSTATUS ST_INVALID_PARAMETER_ = (NTSTATUS)0xC000000Du;
constexpr NTSTATUS ST_NO_MEMORY_ = (NTSTATUS)0xC0000017u;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL_ = (NTSTATUS)0xC0000023u;
constexpr NTSTATUS NTE_BAD_DATA_ = (NTSTATUS)0x80090005u;

static bool fill_csprng(void *buf, size_t n)
{
    if (!n) return true;
    if (!buf || !tt_mem_writable(buf, n)) return false;
    return tt_getrandom_full(buf, n);
}

static WINAPI BOOL tt_ProcessPrng(BYTE *pbData, SIZE_T cbData)
{
    if (!cbData) return TRUE;
    return fill_csprng(pbData, (size_t)cbData) ? TRUE : FALSE;
}

static WINAPI BOOL tt_ProcessPrngGuid(GUID *pGuid)
{
    if (!pGuid || !tt_mem_writable(pGuid, sizeof(GUID))) {   /* Win11 26100 faults on a bad pointer */
        ULONG_PTR info[2] = { 1, (ULONG_PTR)pGuid };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return FALSE;
    }
    uint8_t b[16];
    if (!fill_csprng(b, sizeof b)) return FALSE;
    b[7] = (uint8_t)((b[7] & 0x0Fu) | 0x40u); /* RFC 4122 version 4 (Data3 high nibble, little-endian) */
    b[8] = (uint8_t)((b[8] & 0x3Fu) | 0x80u); /* RFC 4122 variant 1 */
    memcpy(pGuid, b, sizeof b);
    return TRUE;
}

/* the provider name and flags are not checked: this DLL is the primitive provider */
static WINAPI NTSTATUS tt_GetCipherInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(1, a, o); }
static WINAPI NTSTATUS tt_GetHashInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(2, a, o); }
static WINAPI NTSTATUS tt_GetAsymmetricEncryptionInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(3, a, o); }
static WINAPI NTSTATUS tt_GetSecretAgreementInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(4, a, o); }
static WINAPI NTSTATUS tt_GetSignatureInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(5, a, o); }
static WINAPI NTSTATUS tt_GetRngInterface(const WCHAR *, void **o, ULONG) { return tt_bcp_get_interface(6, nullptr, o); }
static WINAPI NTSTATUS tt_GetKeyDerivationInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(7, a, o); }
static WINAPI NTSTATUS tt_GetKeyEncapsulationInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(8, a, o); }

static WINAPI NTSTATUS tt_MSCryptConvertRsaPrivateBlobToFullRsaBlob(
    const void *in_blob, ULONG in_len, void *out_blob, ULONG out_len, ULONG *res_len)
{
    /* Win11 26100: missing/malformed blob returns NTE_BAD_DATA without touching *res_len */
    struct rsa_hdr { ULONG magic, bits, cbe, cbn, cbp, cbq; };
    if (!in_blob || in_len < sizeof(rsa_hdr) || !tt_mem_readable(in_blob, in_len)) return NTE_BAD_DATA_;

    /* Snapshot input once to avoid guest TOCTOU */
    if (!tt::try_alloc_probe(in_len)) return ST_NO_MEMORY_;
    std::vector<BYTE> snap(in_len);
    memcpy(snap.data(), in_blob, in_len);

    rsa_hdr h{};
    memcpy(&h, snap.data(), sizeof h);
    size_t in_need = sizeof h, out_need = 0;
    /* Win11 26100: bad magic or truncated input (< header lengths) -> NTE_BAD_DATA;
     * invalid RSA field values or math failure -> STATUS_INVALID_PARAMETER. */
    if (h.magic != 0x32415352u /* "RSA2" */ ||
        !tt::checked_add(in_need, (size_t)h.cbe, &in_need) ||
        !tt::checked_add(in_need, (size_t)h.cbn, &in_need) ||
        !tt::checked_add(in_need, (size_t)h.cbp, &in_need) ||
        !tt::checked_add(in_need, (size_t)h.cbq, &in_need) ||
        in_len < in_need) {
        OPENSSL_cleanse(snap.data(), snap.size());
        return NTE_BAD_DATA_;
    }
    if (h.bits < 512 || !h.cbe || !h.cbn || !h.cbp || !h.cbq ||
        h.cbe > 0x7FFFFFFFu || h.cbn > 0x7FFFFFFFu || h.cbp > 0x7FFFFFFFu || h.cbq > 0x7FFFFFFFu ||
        (h.bits + 7u) / 8u != h.cbn) {
        OPENSSL_cleanse(snap.data(), snap.size());
        return ST_INVALID_PARAMETER_;
    }
    out_need = in_need;
    if (!tt::checked_add(out_need, (size_t)h.cbp, &out_need) ||
        !tt::checked_add(out_need, (size_t)h.cbq, &out_need) ||
        !tt::checked_add(out_need, (size_t)h.cbp, &out_need) ||
        !tt::checked_add(out_need, (size_t)h.cbn, &out_need) ||
        out_need > 0xFFFFFFFFu) {
        OPENSSL_cleanse(snap.data(), snap.size());
        return ST_INVALID_PARAMETER_;
    }

    const BYTE *pe = snap.data() + sizeof h;
    const BYTE *pn = pe + h.cbe;
    const BYTE *pp = pn + h.cbn;
    const BYTE *pq = pp + h.cbp;

    struct bn_guard { BIGNUM *b = nullptr; ~bn_guard() { BN_clear_free(b); } };
    bn_guard N, E, P, Q, D, DP, DQ, QI, p1, q1, phi, prod;
    N.b = BN_bin2bn(pn, (int)h.cbn, nullptr);
    E.b = BN_bin2bn(pe, (int)h.cbe, nullptr);
    P.b = BN_bin2bn(pp, (int)h.cbp, nullptr);
    Q.b = BN_bin2bn(pq, (int)h.cbq, nullptr);
    D.b = BN_new(); DP.b = BN_new(); DQ.b = BN_new(); QI.b = BN_new();
    p1.b = BN_new(); q1.b = BN_new(); phi.b = BN_new(); prod.b = BN_new();
    BN_CTX *ctx = BN_CTX_new();

    bool ok = ctx && N.b && E.b && P.b && Q.b && D.b && DP.b && DQ.b && QI.b &&
              p1.b && q1.b && phi.b && prod.b &&
              !BN_is_zero(N.b) && !BN_is_zero(E.b) && !BN_is_one(E.b) &&
              !BN_is_zero(P.b) && !BN_is_one(P.b) && !BN_is_zero(Q.b) && !BN_is_one(Q.b) &&
              BN_mul(prod.b, P.b, Q.b, ctx) && BN_cmp(prod.b, N.b) == 0 &&
              BN_sub(p1.b, P.b, BN_value_one()) && BN_sub(q1.b, Q.b, BN_value_one()) &&
              BN_mul(phi.b, p1.b, q1.b, ctx) &&
              BN_mod_inverse(D.b, E.b, phi.b, ctx) &&
              BN_mod(DP.b, D.b, p1.b, ctx) &&
              BN_mod(DQ.b, D.b, q1.b, ctx) &&
              BN_mod_inverse(QI.b, Q.b, P.b, ctx);
    BN_CTX_free(ctx);
    ERR_clear_error();
    if (!ok) {
        OPENSSL_cleanse(snap.data(), snap.size());
        return ST_INVALID_PARAMETER_;
    }

    if (!res_len || !tt_mem_writable(res_len, sizeof(*res_len))) {
        OPENSSL_cleanse(snap.data(), snap.size());
        return ST_INVALID_PARAMETER_;
    }
    *res_len = (ULONG)out_need;
    if (!out_blob) {
        OPENSSL_cleanse(snap.data(), snap.size());
        return 0;
    }
    if (out_len < out_need) {
        OPENSSL_cleanse(snap.data(), snap.size());
        return ST_BUFFER_TOO_SMALL_;
    }
    if (!tt_mem_writable(out_blob, out_need)) {
        OPENSSL_cleanse(snap.data(), snap.size());
        return ST_INVALID_PARAMETER_;
    }
    if (!tt::try_alloc_probe(out_need)) {
        OPENSSL_cleanse(snap.data(), snap.size());
        return ST_NO_MEMORY_;
    }

    std::vector<BYTE> out(out_need);
    h.magic = 0x33415352u; /* "RSA3" = BCRYPT_RSAFULLPRIVATE_MAGIC */
    memcpy(out.data(), &h, sizeof h);
    memcpy(out.data() + sizeof h, snap.data() + sizeof h, in_need - sizeof h);
    BYTE *dst = out.data() + in_need;
    bool ser = BN_bn2binpad(DP.b, dst, (int)h.cbp) == (int)h.cbp &&
               BN_bn2binpad(DQ.b, dst + h.cbp, (int)h.cbq) == (int)h.cbq &&
               BN_bn2binpad(QI.b, dst + h.cbp + h.cbq, (int)h.cbp) == (int)h.cbp &&
               BN_bn2binpad(D.b, dst + 2u * h.cbp + h.cbq, (int)h.cbn) == (int)h.cbn;
    OPENSSL_cleanse(snap.data(), snap.size());
    if (!ser) {
        OPENSSL_cleanse(out.data(), out.size());
        return ST_INVALID_PARAMETER_;
    }
    memcpy(out_blob, out.data(), out_need);
    OPENSSL_cleanse(out.data(), out.size());
    return 0;
}

} /* namespace */

TT_EXPORTS("bcryptprimitives", bcryptprimitives_dll,
    TT_X(GetAsymmetricEncryptionInterface),
    TT_X(GetCipherInterface),
    TT_X(GetHashInterface),
    TT_X(GetKeyDerivationInterface),
    TT_X(GetKeyEncapsulationInterface),
    TT_X(GetRngInterface),
    TT_X(GetSecretAgreementInterface),
    TT_X(GetSignatureInterface),
    TT_X(MSCryptConvertRsaPrivateBlobToFullRsaBlob),
    TT_X(ProcessPrng),
    TT_X(ProcessPrngGuid))
